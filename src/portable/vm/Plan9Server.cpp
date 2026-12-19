// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "Plan9Server.h"

#include "../common/SocketUtils.h"
#include "../session/Channel.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <concepts>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace wsl::portable::vm {

namespace {

// ============================================================================
// 9P2000.L Protocol Constants
// ============================================================================

constexpr std::string_view kProtocolVersion9P2000L = "9P2000.L";
constexpr std::string_view kProtocolVersionUnknown = "unknown";

constexpr uint32_t kHeaderSize = 7; // size[4] + type[1] + tag[2]
constexpr uint32_t kQidSize = 13;   // type[1] + version[4] + path[8]
constexpr uint32_t kMinMsize = 256;
constexpr uint32_t kMaxMsize = 65536;
constexpr uint32_t kIoHeaderOverhead = 24;
static_assert(kMinMsize >= kIoHeaderOverhead && kMinMsize >= kHeaderSize + 4);
constexpr uint32_t kNoFid = 0xFFFFFFFFu;
constexpr uint32_t kV9fsMagic = 0x01021997u;
constexpr uint32_t kLxAtRemoveDir = 0x200u;

// Message types (9P2000.L)
constexpr uint8_t kRlerror = 7;
constexpr uint8_t kTstatfs = 8;
constexpr uint8_t kTlopen = 12;
constexpr uint8_t kTlcreate = 14;
constexpr uint8_t kTrename = 20;
constexpr uint8_t kTreadlink = 22;
constexpr uint8_t kTgetattr = 24;
constexpr uint8_t kTsetattr = 26;
constexpr uint8_t kTreaddir = 40;
constexpr uint8_t kTfsync = 50;
constexpr uint8_t kTlock = 52;
constexpr uint8_t kTgetlock = 54;
constexpr uint8_t kTmkdir = 72;
constexpr uint8_t kTrenameat = 74;
constexpr uint8_t kTunlinkat = 76;
constexpr uint8_t kTversion = 100;
constexpr uint8_t kTattach = 104;
constexpr uint8_t kTflush = 108;
constexpr uint8_t kTwalk = 110;
constexpr uint8_t kTread = 116;
constexpr uint8_t kTwrite = 118;
constexpr uint8_t kTclunk = 120;
constexpr uint8_t kTremove = 122;

// Qid types
constexpr uint8_t kQtFile = 0x00;
constexpr uint8_t kQtSymlink = 0x02;
constexpr uint8_t kQtDir = 0x80;

// Linux mode bits
constexpr uint32_t kLxSIfdir = 0040000u;
constexpr uint32_t kLxSIfreg = 0100000u;
constexpr uint32_t kLxSIflnk = 0120000u;

// Linux dirent d_type values
constexpr uint8_t kLxDtUnknown = 0;
constexpr uint8_t kLxDtDir = 4;
constexpr uint8_t kLxDtReg = 8;
constexpr uint8_t kLxDtLnk = 10;

// 9P2000.L getattr valid mask
constexpr uint64_t kGetAttrBasicMask = 0x000007FFULL;

// 9P2000.L setattr valid bits
constexpr uint32_t kSetAttrMode = 0x001u;
constexpr uint32_t kSetAttrUid = 0x002u;
constexpr uint32_t kSetAttrGid = 0x004u;
constexpr uint32_t kSetAttrSize = 0x008u;
constexpr uint32_t kSetAttrAtime = 0x010u;
constexpr uint32_t kSetAttrMtime = 0x020u;
constexpr uint32_t kSetAttrCtime = 0x040u;
constexpr uint32_t kSetAttrAtimeSet = 0x080u;
constexpr uint32_t kSetAttrMtimeSet = 0x100u;

// 9P2000.L open flags (Linux x86_64 octal values)
constexpr uint32_t kOpenReadOnly = 00u;
constexpr uint32_t kOpenWriteOnly = 01u;
constexpr uint32_t kOpenReadWrite = 02u;
constexpr uint32_t kOpenAccessMask = 03u;
constexpr uint32_t kOpenExclusive = 0200u;
constexpr uint32_t kOpenTruncate = 01000u;
constexpr uint32_t kOpenAppend = 02000u;
constexpr uint32_t kOpenDirectory = 0200000u;
[[maybe_unused]] constexpr uint32_t kOpenNoFollow = 0400000u;

// 9P2000.L lock constants
constexpr uint8_t kLockStatusSuccess = 0;
constexpr uint8_t kLockTypeUnlock = 2; // Linux F_UNLCK

// Positive Linux x86_64 errno values for Rlerror
[[maybe_unused]] constexpr uint32_t kLxEperm = 1;
[[maybe_unused]] constexpr uint32_t kLxEnoent = 2;
[[maybe_unused]] constexpr uint32_t kLxEio = 5;
[[maybe_unused]] constexpr uint32_t kLxEbadf = 9;
[[maybe_unused]] constexpr uint32_t kLxEnomem = 12;
[[maybe_unused]] constexpr uint32_t kLxEacces = 13;
[[maybe_unused]] constexpr uint32_t kLxEbusy = 16;
[[maybe_unused]] constexpr uint32_t kLxEexist = 17;
[[maybe_unused]] constexpr uint32_t kLxExdev = 18;
[[maybe_unused]] constexpr uint32_t kLxEnotdir = 20;
[[maybe_unused]] constexpr uint32_t kLxEisdir = 21;
[[maybe_unused]] constexpr uint32_t kLxEinval = 22;
[[maybe_unused]] constexpr uint32_t kLxEnfile = 23;
[[maybe_unused]] constexpr uint32_t kLxEmfile = 24;
[[maybe_unused]] constexpr uint32_t kLxEtxtbsy = 26;
[[maybe_unused]] constexpr uint32_t kLxEfbig = 27;
[[maybe_unused]] constexpr uint32_t kLxEnospc = 28;
[[maybe_unused]] constexpr uint32_t kLxEspipe = 29;
[[maybe_unused]] constexpr uint32_t kLxErofs = 30;
[[maybe_unused]] constexpr uint32_t kLxEmlink = 31;
[[maybe_unused]] constexpr uint32_t kLxEpipe = 32;
[[maybe_unused]] constexpr uint32_t kLxErange = 34;
[[maybe_unused]] constexpr uint32_t kLxEnametoolong = 36;
[[maybe_unused]] constexpr uint32_t kLxEnosys = 38;
[[maybe_unused]] constexpr uint32_t kLxEnotempty = 39;
[[maybe_unused]] constexpr uint32_t kLxEloop = 40;
[[maybe_unused]] constexpr uint32_t kLxEoverflow = 75;
[[maybe_unused]] constexpr uint32_t kLxEopnotsupp = 95;

// ============================================================================
// Socket Helpers
// ============================================================================

bool RecvExact(NativeSocket sock, uint8_t* dst, size_t len, const std::atomic<bool>& stopped) noexcept
{
    const auto fd = static_cast<sockets::Handle>(sock);
    while (len > 0)
    {
        if (stopped.load(std::memory_order_acquire))
        {
            return false;
        }

#if defined(_WIN32)
        WSAPOLLFD pfd{fd, POLLRDNORM, 0};
        const int rc = ::WSAPoll(&pfd, 1, 100);
#else
        pollfd pfd{fd, POLLIN, 0};
        const int rc = ::poll(&pfd, 1, 100);
#endif
        if (rc == 0 || (rc < 0 && sockets::LastError() == sockets::kInterrupted))
        {
            continue;
        }
        if (rc < 0 || (pfd.revents & POLLNVAL) != 0)
        {
            return false;
        }

#if defined(_WIN32)
        static_assert(kMaxMsize <= std::numeric_limits<int>::max());
        const int n = ::recv(fd, reinterpret_cast<char*>(dst), static_cast<int>(len), 0);
#else
        const ssize_t n = ::recv(fd, dst, len, 0);
#endif
        if (n < 0 && sockets::LastError() == sockets::kInterrupted)
        {
            continue;
        }
        if (n <= 0)
        {
            return false;
        }
        dst += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

bool SendAll(NativeSocket sock, const uint8_t* src, size_t len) noexcept
{
    while (len > 0)
    {
        const int64_t n = sockets::SendChunk(sock, src, len);
        if (n < 0 && sockets::LastError() == sockets::kInterrupted)
        {
            continue;
        }
        if (n <= 0)
        {
            return false;
        }
        src += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

// ============================================================================
// Little-Endian Wire Framing Helpers
// ============================================================================

struct Qid
{
    uint8_t type = kQtFile;
    uint32_t version = 0;
    uint64_t path = 0;
};

struct FileAttr
{
    Qid qid{};
    uint32_t mode = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t nlink = 1;
    uint64_t rdev = 0;
    uint64_t size = 0;
    uint64_t blksize = 4096;
    uint64_t blocks = 0;
    uint64_t atimeSec = 0;
    uint64_t atimeNsec = 0;
    uint64_t mtimeSec = 0;
    uint64_t mtimeNsec = 0;
    uint64_t ctimeSec = 0;
    uint64_t ctimeNsec = 0;
};

struct StatFsInfo
{
    uint32_t type = kV9fsMagic;
    uint32_t bsize = 4096;
    uint64_t blocks = 0;
    uint64_t bfree = 0;
    uint64_t bavail = 0;
    uint64_t files = 0;
    uint64_t ffree = 0;
    uint64_t fsid = 0;
    uint32_t namelen = 255;
};

template <std::unsigned_integral T>
T DecodeLittleEndian(const uint8_t* data) noexcept
{
    uint64_t value = 0;
    for (size_t i = 0; i < sizeof(T); ++i)
    {
        value |= static_cast<uint64_t>(data[i]) << (8 * i);
    }
    return static_cast<T>(value);
}

template <std::unsigned_integral T>
void EncodeLittleEndian(uint8_t* data, T value) noexcept
{
    for (size_t i = 0; i < sizeof(T); ++i)
    {
        data[i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

class WireReader
{
public:
    WireReader(const uint8_t* data, size_t size) noexcept : m_data(data, size)
    {
    }

    template <typename... Fields>
    bool Read(Fields&... fields) noexcept
    {
        return (ReadField(fields) && ...);
    }

    bool ReadBytes(size_t count, const uint8_t*& out) noexcept
    {
        if (count > m_data.size())
        {
            return false;
        }
        out = m_data.data();
        m_data = m_data.subspan(count);
        return true;
    }

private:
    template <std::unsigned_integral T>
    bool ReadField(T& out) noexcept
    {
        const uint8_t* data;
        if (!ReadBytes(sizeof(T), data))
        {
            return false;
        }
        out = DecodeLittleEndian<T>(data);
        return true;
    }

    bool ReadField(std::string_view& out) noexcept
    {
        uint16_t len;
        const uint8_t* data;
        if (!ReadField(len) || !ReadBytes(len, data))
        {
            return false;
        }
        out = std::string_view(reinterpret_cast<const char*>(data), len);
        return true;
    }

    std::span<const uint8_t> m_data;
};

class WireWriter
{
public:
    explicit WireWriter(std::vector<uint8_t>& buf, uint32_t maxSize) noexcept
        : m_buf(buf), m_maxSize(maxSize)
    {
    }

    void Begin(uint8_t type, uint16_t tag)
    {
        m_buf.resize(kHeaderSize);
        m_buf[4] = type;
        EncodeLittleEndian(m_buf.data() + 5, tag);
    }

    size_t Size() const noexcept
    {
        return m_buf.size();
    }

    template <typename... Fields>
    bool Write(const Fields&... fields)
    {
        return (WriteField(fields) && ...);
    }

    uint8_t* ReserveTail(size_t len)
    {
        const size_t offset = m_buf.size();
        if (len > m_maxSize - offset)
        {
            return nullptr;
        }
        m_buf.resize(offset + len);
        return m_buf.data() + offset;
    }

    void PatchU32(size_t offset, uint32_t value) noexcept
    {
        EncodeLittleEndian(m_buf.data() + offset, value);
    }

    void Truncate(size_t newSize) noexcept
    {
        if (newSize < m_buf.size())
        {
            m_buf.resize(newSize);
        }
    }

    void Finalize() noexcept
    {
        PatchU32(0, static_cast<uint32_t>(m_buf.size()));
    }

private:
    template <std::unsigned_integral T>
    bool WriteField(T value)
    {
        uint8_t* dst = ReserveTail(sizeof(T));
        if (!dst)
        {
            return false;
        }
        EncodeLittleEndian(dst, value);
        return true;
    }

    bool WriteField(const Qid& qid)
    {
        return Write(qid.type, qid.version, qid.path);
    }

    bool WriteField(std::string_view value)
    {
        if (value.size() > std::numeric_limits<uint16_t>::max())
        {
            return false;
        }
        uint8_t* dst = ReserveTail(sizeof(uint16_t) + value.size());
        if (!dst)
        {
            return false;
        }
        EncodeLittleEndian(dst, static_cast<uint16_t>(value.size()));
        if (!value.empty())
        {
            std::memcpy(dst + sizeof(uint16_t), value.data(), value.size());
        }
        return true;
    }

    std::vector<uint8_t>& m_buf;
    uint32_t m_maxSize;
};

// ============================================================================
// Error Mapping & Utility Helpers
// ============================================================================

// FNV-1a over native path bytes, folding ASCII case for Windows paths.
uint64_t HashPath(std::string_view s) noexcept
{
    uint64_t h = 14695981039346656037ULL;
    for (char ch : s)
    {
        auto c = static_cast<unsigned char>(ch);
#if defined(_WIN32)
        if (c >= 'a' && c <= 'z')
        {
            c = static_cast<unsigned char>(c - ('a' - 'A'));
        }
#endif
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return (h == 0) ? 1ULL : h;
}

bool HasInvalidComponentChars(std::string_view name) noexcept
{
    return name.empty() || name.find_first_of("/\\") != std::string_view::npos ||
           name.find('\0') != std::string_view::npos;
}

bool IsValidChildName(std::string_view name) noexcept
{
    return !HasInvalidComponentChars(name) && name != "." && name != "..";
}

struct MountRoot
{
    std::string rootUtf8;
#if defined(_WIN32)
    std::wstring rootWide;
#endif
    uint32_t defaultUid = 0;
    uint32_t defaultGid = 0;
};

void ParseAttachAname(std::string_view aname, MountRoot& root)
{
    const auto parseId = [](std::string_view text, uint32_t& id) {
        uint32_t parsed = 0;
        const auto result = std::from_chars(text.data(), text.data() + text.size(), parsed);
        if (result.ec == std::errc{} && result.ptr == text.data() + text.size())
        {
            id = parsed;
        }
    };

    while (!aname.empty())
    {
        const auto semi = aname.find(';');
        const std::string_view token = aname.substr(0, semi);
        aname.remove_prefix(semi == std::string_view::npos ? aname.size() : semi + 1);

        if (token.empty() || token == "drvfs")
        {
            continue;
        }
        if (token.starts_with("path="))
        {
            root.rootUtf8.assign(token.substr(5));
        }
        else if (token.starts_with("uid="))
        {
            parseId(token.substr(4), root.defaultUid);
        }
        else if (token.starts_with("gid="))
        {
            parseId(token.substr(4), root.defaultGid);
        }
        else if (root.rootUtf8.empty() && token.find('=') == std::string_view::npos)
        {
            // A bare path is also a valid aname.
            root.rootUtf8.assign(token);
        }
    }
}

#if defined(_WIN32)

constexpr uint64_t kWindowsToUnixEpoch100ns = 116444736000000000ULL;

uint32_t MapWin32ErrorToLinuxErrno(DWORD err) noexcept
{
    switch (err)
    {
    case ERROR_SUCCESS:
        return 0;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_DRIVE:
    case ERROR_BAD_NETPATH:
    case ERROR_BAD_NET_NAME:
    case ERROR_MOD_NOT_FOUND:
        return kLxEnoent;
    case ERROR_TOO_MANY_OPEN_FILES:
        return kLxEmfile;
    case ERROR_ACCESS_DENIED:
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
    case ERROR_CANNOT_MAKE:
    case ERROR_PRIVILEGE_NOT_HELD:
        return kLxEacces;
    case ERROR_INVALID_HANDLE:
        return kLxEbadf;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return kLxEnomem;
    case ERROR_CURRENT_DIRECTORY:
    case ERROR_BUSY:
        return kLxEbusy;
    case ERROR_NOT_SAME_DEVICE:
        return kLxExdev;
    case ERROR_WRITE_PROTECT:
        return kLxErofs;
    case ERROR_HANDLE_DISK_FULL:
    case ERROR_DISK_FULL:
        return kLxEnospc;
    case ERROR_NOT_SUPPORTED:
    case ERROR_CALL_NOT_IMPLEMENTED:
        return kLxEopnotsupp;
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS:
        return kLxEexist;
    case ERROR_INVALID_PARAMETER:
    case ERROR_INVALID_NAME:
    case ERROR_BAD_PATHNAME:
        return kLxEinval;
    case ERROR_DIR_NOT_EMPTY:
        return kLxEnotempty;
    case ERROR_FILENAME_EXCED_RANGE:
        return kLxEnametoolong;
    case ERROR_DIRECTORY:
        return kLxEnotdir;
    case ERROR_CANT_RESOLVE_FILENAME:
        return kLxEloop;
    default:
        return kLxEio;
    }
}

void FileTimeToUnix(const FILETIME& ft, uint64_t& secOut, uint64_t& nsecOut) noexcept
{
    const uint64_t ticks = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
                           static_cast<uint64_t>(ft.dwLowDateTime);
    if (ticks <= kWindowsToUnixEpoch100ns)
    {
        secOut = 0;
        nsecOut = 0;
        return;
    }
    const uint64_t unix100ns = ticks - kWindowsToUnixEpoch100ns;
    secOut = unix100ns / 10000000ULL;
    nsecOut = (unix100ns % 10000000ULL) * 100ULL;
}

FILETIME UnixToFileTime(uint64_t sec, uint64_t nsec) noexcept
{
    const uint64_t ticks = kWindowsToUnixEpoch100ns + (sec * 10000000ULL) + (nsec / 100ULL);
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>(ticks >> 32);
    return ft;
}

bool Utf8ToWide(std::string_view utf8, std::wstring& out)
{
    out.clear();
    if (utf8.empty())
    {
        return true;
    }
    if (utf8.size() > static_cast<size_t>(std::numeric_limits<int>::max()))
    {
        return false;
    }
    const int needed = ::MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        utf8.data(),
        static_cast<int>(utf8.size()),
        nullptr,
        0);
    if (needed <= 0)
    {
        return false;
    }
    out.resize(static_cast<size_t>(needed));
    const int converted = ::MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        utf8.data(),
        static_cast<int>(utf8.size()),
        out.data(),
        needed);
    return converted == needed;
}

bool WideToUtf8(std::wstring_view wide, std::string& out)
{
    out.clear();
    if (wide.empty())
    {
        return true;
    }
    if (wide.size() > static_cast<size_t>(std::numeric_limits<int>::max()))
    {
        return false;
    }
    const int needed = ::WideCharToMultiByte(
        CP_UTF8,
        0,
        wide.data(),
        static_cast<int>(wide.size()),
        nullptr,
        0,
        nullptr,
        nullptr);
    if (needed <= 0)
    {
        return false;
    }
    out.resize(static_cast<size_t>(needed));
    const int converted = ::WideCharToMultiByte(
        CP_UTF8,
        0,
        wide.data(),
        static_cast<int>(wide.size()),
        out.data(),
        needed,
        nullptr,
        nullptr);
    return converted == needed;
}

std::wstring ApplyWin32LongPathPrefix(const std::wstring& path)
{
    if (path.size() < 240)
    {
        return path;
    }
    if (path.size() >= 4 && path[0] == L'\\' && path[1] == L'\\' && path[2] == L'?' && path[3] == L'\\')
    {
        return path;
    }
    if (path.size() >= 3 &&
        ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && path[2] == L'\\')
    {
        return L"\\\\?\\" + path;
    }
    return path;
}

#else

uint32_t MapPosixErrnoToLinuxErrno(int err) noexcept
{
    if (err == 0)
    {
        return 0;
    }
    if (err == EPERM) return kLxEperm;
    if (err == ENOENT) return kLxEnoent;
    if (err == EIO) return kLxEio;
    if (err == EBADF) return kLxEbadf;
    if (err == ENOMEM) return kLxEnomem;
    if (err == EACCES) return kLxEacces;
    if (err == EBUSY) return kLxEbusy;
    if (err == EEXIST) return kLxEexist;
    if (err == EXDEV) return kLxExdev;
    if (err == ENOTDIR) return kLxEnotdir;
    if (err == EISDIR) return kLxEisdir;
    if (err == EINVAL) return kLxEinval;
    if (err == ENFILE) return kLxEnfile;
    if (err == EMFILE) return kLxEmfile;
    if (err == ETXTBSY) return kLxEtxtbsy;
    if (err == EFBIG) return kLxEfbig;
    if (err == ENOSPC) return kLxEnospc;
    if (err == ESPIPE) return kLxEspipe;
    if (err == EROFS) return kLxErofs;
    if (err == EMLINK) return kLxEmlink;
    if (err == EPIPE) return kLxEpipe;
    if (err == ERANGE) return kLxErange;
    if (err == ENAMETOOLONG) return kLxEnametoolong;
    if (err == ENOSYS) return kLxEnosys;
    if (err == ENOTEMPTY) return kLxEnotempty;
    if (err == ELOOP) return kLxEloop;
    if (err == EOVERFLOW) return kLxEoverflow;
    if (err == EOPNOTSUPP) return kLxEopnotsupp;
#if defined(ENOTSUP)
    if (err == ENOTSUP) return kLxEopnotsupp;
#endif
    return kLxEio;
}

#endif

// ============================================================================
// Fid State
// ============================================================================

struct DirEntrySnapshot
{
    Qid qid{};
    uint8_t dtype = kLxDtUnknown;
    std::string name;
};

struct FidState
{
    std::shared_ptr<MountRoot> root;
    std::vector<std::string> relComponents;

    bool isOpen = false;
    bool isDirectory = false;
    uint32_t openFlags = 0;

#if defined(_WIN32)
    HANDLE hFile = INVALID_HANDLE_VALUE;
#else
    int fd = -1;
#endif

    std::vector<DirEntrySnapshot> dirEntries;
    bool dirSnapshotValid = false;

    void CloseHandleOnly() noexcept
    {
#if defined(_WIN32)
        if (hFile != INVALID_HANDLE_VALUE)
        {
            ::CloseHandle(hFile);
            hFile = INVALID_HANDLE_VALUE;
        }
#else
        if (fd >= 0)
        {
            ::close(fd);
            fd = -1;
        }
#endif
        isOpen = false;
        isDirectory = false;
        openFlags = 0;
        dirEntries.clear();
        dirSnapshotValid = false;
    }

    ~FidState()
    {
        CloseHandleOnly();
    }

    FidState() = default;
    FidState(const FidState&) = delete;
    FidState& operator=(const FidState&) = delete;
};

// ============================================================================
// Filesystem Abstraction Layer (Win32 + POSIX)
// ============================================================================

void AppendPathComponent(std::string& path, std::string_view name)
{
#if defined(_WIN32)
    constexpr char kSep = '\\';
#else
    constexpr char kSep = '/';
#endif
    if (!path.empty() && path.back() != kSep)
    {
        path.push_back(kSep);
    }
    path.append(name);
}

std::string BuildNativePathUtf8(const MountRoot& root, const std::vector<std::string>& comps)
{
    std::string full = root.rootUtf8;
    for (const auto& c : comps)
    {
        AppendPathComponent(full, c);
    }
    return full;
}

uint32_t QueryPathAttr(const MountRoot& root, const std::vector<std::string>& comps, FileAttr& out);

uint32_t ResolveChild(const FidState& dirFid, std::string_view name, std::vector<std::string>& childComps)
{
    FileAttr dirAttr{};
    if (const uint32_t err = QueryPathAttr(*dirFid.root, dirFid.relComponents, dirAttr))
    {
        return err;
    }
    if (dirAttr.qid.type != kQtDir)
    {
        return kLxEnotdir;
    }

    childComps = dirFid.relComponents;
    childComps.emplace_back(name);
    return 0;
}

void BeginDirectorySnapshot(FidState& fid)
{
    auto addDirectory = [&](const std::vector<std::string>& comps, const char* name) {
#if defined(_WIN32)
        const uint64_t id = HashPath(BuildNativePathUtf8(*fid.root, comps));
#else
        FileAttr attr{};
        (void)QueryPathAttr(*fid.root, comps, attr);
        const uint64_t id = attr.qid.path;
#endif
        fid.dirEntries.push_back({{kQtDir, 0, id}, kLxDtDir, name});
    };

    fid.dirEntries.clear();
    addDirectory(fid.relComponents, ".");
    auto parent = fid.relComponents;
    if (!parent.empty())
    {
        parent.pop_back();
    }
    addDirectory(parent, ".."); // Clamp to the mount root.
}

DirEntrySnapshot MakeDirEntry(std::string name, uint64_t id, bool isDir, bool isSymlink)
{
    if (isSymlink)
    {
        return {{kQtSymlink, 0, id}, kLxDtLnk, std::move(name)};
    }
    if (isDir)
    {
        return {{kQtDir, 0, id}, kLxDtDir, std::move(name)};
    }
    return {{kQtFile, 0, id}, kLxDtReg, std::move(name)};
}

#if defined(_WIN32)

bool BuildWin32Path(
    const MountRoot& root,
    const std::vector<std::string>& comps,
    std::wstring& wideOut,
    std::string& utf8Out)
{
    utf8Out = BuildNativePathUtf8(root, comps);
    std::wstring rawWide;
    if (!Utf8ToWide(utf8Out, rawWide))
    {
        return false;
    }
    wideOut = ApplyWin32LongPathPrefix(rawWide);
    return true;
}

uint32_t ResolveAttachRoot(const std::string& posixRootDir, MountRoot& root)
{
    auto& candidate = root.rootUtf8;
    if (candidate.empty())
    {
        candidate = posixRootDir.empty() ? "C:\\" : posixRootDir;
    }
    std::replace(candidate.begin(), candidate.end(), '/', '\\');

    // Normalize "C:" -> "C:\"
    if (candidate.size() == 2 &&
        std::isalpha(static_cast<unsigned char>(candidate[0])) &&
        candidate[1] == ':')
    {
        candidate.push_back('\\');
    }

    // Strip redundant trailing backslashes except for drive roots like "C:\".
    while (candidate.size() > 3 && candidate.back() == '\\')
    {
        candidate.pop_back();
    }

    std::wstring wide;
    if (!Utf8ToWide(candidate, wide))
    {
        return kLxEinval;
    }

    const std::wstring prefixed = ApplyWin32LongPathPrefix(wide);
    const DWORD attrs = ::GetFileAttributesW(prefixed.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES)
    {
        return MapWin32ErrorToLinuxErrno(::GetLastError());
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0)
    {
        return kLxEnotdir;
    }

    root.rootWide = std::move(wide);
    return 0;
}

uint32_t QueryPathAttr(const MountRoot& root, const std::vector<std::string>& comps, FileAttr& out)
{
    std::wstring widePath;
    std::string utf8Path;
    if (!BuildWin32Path(root, comps, widePath, utf8Path))
    {
        return kLxEinval;
    }

    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!::GetFileAttributesExW(widePath.c_str(), GetFileExInfoStandard, &fad))
    {
        return MapWin32ErrorToLinuxErrno(::GetLastError());
    }

    bool isSymlink = false;
    if ((fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    {
        WIN32_FIND_DATAW fd{};
        HANDLE hFind = ::FindFirstFileW(widePath.c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE)
        {
            if (fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK)
            {
                isSymlink = true;
            }
            ::FindClose(hFind);
        }
    }

    const bool isDir = (!isSymlink) && ((fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
    const bool isReadOnly = (fad.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0;

    out = FileAttr{};
    out.qid.path = HashPath(utf8Path);

    if (isSymlink)
    {
        out.qid.type = kQtSymlink;
        out.mode = kLxSIflnk | 0777u;
    }
    else if (isDir)
    {
        out.qid.type = kQtDir;
        out.mode = kLxSIfdir | 0755u;
        out.nlink = 2;
    }
    else
    {
        out.qid.type = kQtFile;
        // DrvFs sets +x on files so Windows .exe binfmt interop works; 0555 if READONLY.
        out.mode = kLxSIfreg | (isReadOnly ? 0555u : 0755u);
        out.size = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) |
                   static_cast<uint64_t>(fad.nFileSizeLow);
    }

    out.uid = root.defaultUid;
    out.gid = root.defaultGid;
    out.blocks = (out.size + 511ULL) / 512ULL;

    FileTimeToUnix(fad.ftLastAccessTime, out.atimeSec, out.atimeNsec);
    FileTimeToUnix(fad.ftLastWriteTime, out.mtimeSec, out.mtimeNsec);
    out.ctimeSec = out.mtimeSec;
    out.ctimeNsec = out.mtimeNsec;
    return 0;
}

uint32_t ApplySetAttr(
    FidState& fid,
    uint32_t valid,
    uint32_t mode,
    uint64_t size,
    uint64_t atimeSec,
    uint64_t atimeNsec,
    uint64_t mtimeSec,
    uint64_t mtimeNsec)
{
    std::wstring widePath;
    std::string utf8Path;
    if (!BuildWin32Path(*fid.root, fid.relComponents, widePath, utf8Path))
    {
        return kLxEinval;
    }

    const DWORD curAttrs = ::GetFileAttributesW(widePath.c_str());
    if (curAttrs == INVALID_FILE_ATTRIBUTES)
    {
        return MapWin32ErrorToLinuxErrno(::GetLastError());
    }
    const bool isDir = (curAttrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

    if ((valid & kSetAttrSize) != 0)
    {
        if (isDir)
        {
            return kLxEisdir;
        }
        HANDLE h = ::CreateFileW(
            widePath.c_str(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (h == INVALID_HANDLE_VALUE)
        {
            return MapWin32ErrorToLinuxErrno(::GetLastError());
        }
        LARGE_INTEGER li{};
        if (size > static_cast<uint64_t>(std::numeric_limits<LONGLONG>::max()))
        {
            ::CloseHandle(h);
            return kLxEinval;
        }
        li.QuadPart = static_cast<LONGLONG>(size);
        const BOOL seekOk = ::SetFilePointerEx(h, li, nullptr, FILE_BEGIN);
        const BOOL eofOk = seekOk ? ::SetEndOfFile(h) : FALSE;
        const DWORD lastErr = eofOk ? ERROR_SUCCESS : ::GetLastError();
        ::CloseHandle(h);
        if (!eofOk)
        {
            return MapWin32ErrorToLinuxErrno(lastErr);
        }
    }

    if ((valid & (kSetAttrAtime | kSetAttrMtime)) != 0)
    {
        HANDLE h = ::CreateFileW(
            widePath.c_str(),
            FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            nullptr);
        if (h == INVALID_HANDLE_VALUE)
        {
            return MapWin32ErrorToLinuxErrno(::GetLastError());
        }

        FILETIME ftAtime{};
        FILETIME ftMtime{};
        const FILETIME* pAtime = nullptr;
        const FILETIME* pMtime = nullptr;

        if ((valid & kSetAttrAtime) != 0)
        {
            if ((valid & kSetAttrAtimeSet) != 0)
            {
                ftAtime = UnixToFileTime(atimeSec, atimeNsec);
            }
            else
            {
                ::GetSystemTimeAsFileTime(&ftAtime);
            }
            pAtime = &ftAtime;
        }

        if ((valid & kSetAttrMtime) != 0)
        {
            if ((valid & kSetAttrMtimeSet) != 0)
            {
                ftMtime = UnixToFileTime(mtimeSec, mtimeNsec);
            }
            else
            {
                ::GetSystemTimeAsFileTime(&ftMtime);
            }
            pMtime = &ftMtime;
        }

        const BOOL timeOk = ::SetFileTime(h, nullptr, pAtime, pMtime);
        const DWORD lastErr = timeOk ? ERROR_SUCCESS : ::GetLastError();
        ::CloseHandle(h);
        if (!timeOk)
        {
            return MapWin32ErrorToLinuxErrno(lastErr);
        }
    }

    if ((valid & kSetAttrMode) != 0 && !isDir)
    {
        const bool wantReadOnly = (mode & 0222u) == 0;
        DWORD newAttrs = curAttrs;
        if (wantReadOnly)
        {
            newAttrs |= FILE_ATTRIBUTE_READONLY;
        }
        else
        {
            newAttrs &= ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY);
        }
        if (newAttrs != curAttrs)
        {
            if (!::SetFileAttributesW(widePath.c_str(), newAttrs))
            {
                return MapWin32ErrorToLinuxErrno(::GetLastError());
            }
        }
    }

    // Uid/Gid/Ctime are accepted as no-ops on DrvFs.
    (void)kSetAttrUid;
    (void)kSetAttrGid;
    (void)kSetAttrCtime;
    return 0;
}

uint32_t OpenRegularFile(
    FidState& fid,
    const std::vector<std::string>& components,
    uint32_t flags,
    std::optional<uint32_t> createMode,
    Qid& outQid)
{
    std::wstring widePath;
    std::string utf8Path;
    if (!BuildWin32Path(*fid.root, components, widePath, utf8Path))
    {
        return kLxEinval;
    }

    DWORD access;
    switch (flags & kOpenAccessMask)
    {
    case kOpenReadOnly: access = GENERIC_READ; break;
    case kOpenWriteOnly: access = GENERIC_WRITE; break;
    case kOpenReadWrite: access = GENERIC_READ | GENERIC_WRITE; break;
    default: return kLxEinval;
    }

    const bool truncate = (flags & kOpenTruncate) != 0;
    DWORD disposition = truncate ? TRUNCATE_EXISTING : OPEN_EXISTING;
    DWORD attributes = FILE_ATTRIBUTE_NORMAL;
    if (createMode)
    {
        disposition = (flags & kOpenExclusive) ? CREATE_NEW : (truncate ? CREATE_ALWAYS : OPEN_ALWAYS);
        if ((*createMode & 0222u) == 0)
        {
            attributes = FILE_ATTRIBUTE_READONLY;
        }
    }

    HANDLE h = ::CreateFileW(
        widePath.c_str(),
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        disposition,
        attributes,
        nullptr);
    if (h == INVALID_HANDLE_VALUE)
    {
        return MapWin32ErrorToLinuxErrno(::GetLastError());
    }

    fid.hFile = h;
    if (createMode)
    {
        outQid = {kQtFile, 0, HashPath(utf8Path)};
    }
    fid.isOpen = true;
    fid.openFlags = flags;
    return 0;
}

uint32_t ReadOpenFile(FidState& fid, uint64_t offset, uint8_t* dst, uint32_t count, uint32_t& bytesReadOut)
{
    bytesReadOut = 0;
    if (count == 0)
    {
        return 0;
    }
    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(offset & 0xFFFFFFFFULL);
    ov.OffsetHigh = static_cast<DWORD>(offset >> 32);

    DWORD got = 0;
    if (!::ReadFile(fid.hFile, dst, count, &got, &ov))
    {
        const DWORD err = ::GetLastError();
        if (err == ERROR_HANDLE_EOF)
        {
            bytesReadOut = 0;
            return 0;
        }
        return MapWin32ErrorToLinuxErrno(err);
    }
    bytesReadOut = static_cast<uint32_t>(got);
    return 0;
}

uint32_t WriteOpenFile(
    FidState& fid,
    uint64_t offset,
    const uint8_t* src,
    uint32_t count,
    uint32_t& bytesWrittenOut)
{
    bytesWrittenOut = 0;
    if (count == 0)
    {
        return 0;
    }
    uint64_t targetOffset = offset;
    if ((fid.openFlags & kOpenAppend) != 0)
    {
        LARGE_INTEGER zero{};
        LARGE_INTEGER endPos{};
        if (!::SetFilePointerEx(fid.hFile, zero, &endPos, FILE_END))
        {
            return MapWin32ErrorToLinuxErrno(::GetLastError());
        }
        targetOffset = static_cast<uint64_t>(endPos.QuadPart);
    }

    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(targetOffset & 0xFFFFFFFFULL);
    ov.OffsetHigh = static_cast<DWORD>(targetOffset >> 32);

    DWORD written = 0;
    if (!::WriteFile(fid.hFile, src, count, &written, &ov))
    {
        return MapWin32ErrorToLinuxErrno(::GetLastError());
    }
    bytesWrittenOut = static_cast<uint32_t>(written);
    return 0;
}

uint32_t SnapshotDirectory(FidState& fid)
{
    std::wstring wideDir;
    std::string utf8Dir;
    if (!BuildWin32Path(*fid.root, fid.relComponents, wideDir, utf8Dir))
    {
        return kLxEinval;
    }

    BeginDirectorySnapshot(fid);

    std::wstring pattern = wideDir;
    if (!pattern.empty() && pattern.back() != L'\\')
    {
        pattern.push_back(L'\\');
    }
    pattern.push_back(L'*');

    WIN32_FIND_DATAW fd{};
    HANDLE hFind = ::FindFirstFileExW(
        pattern.c_str(),
        FindExInfoBasic,
        &fd,
        FindExSearchNameMatch,
        nullptr,
        0);
    if (hFind == INVALID_HANDLE_VALUE)
    {
        const DWORD err = ::GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_NO_MORE_FILES)
        {
            return 0;
        }
        return MapWin32ErrorToLinuxErrno(err);
    }

    do
    {
        const std::wstring_view wname(fd.cFileName);
        if (wname == L"." || wname == L"..")
        {
            continue;
        }
        std::string childName;
        if (!WideToUtf8(wname, childName) || childName.empty())
        {
            continue;
        }

        std::string childUtf8 = utf8Dir;
        AppendPathComponent(childUtf8, childName);
        const bool isSym = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
                           fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK;
        const bool isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        fid.dirEntries.push_back(MakeDirEntry(std::move(childName), HashPath(childUtf8), isDir, isSym));
    } while (::FindNextFileW(hFind, &fd));

    const DWORD err = ::GetLastError();
    ::FindClose(hFind);
    if (err != ERROR_NO_MORE_FILES)
    {
        return MapWin32ErrorToLinuxErrno(err);
    }

    return 0;
}

uint32_t CreateDirectoryChild(
    const FidState& dirFid,
    std::string_view name,
    uint32_t /*mode*/,
    Qid& outQid)
{
    std::vector<std::string> childComps;
    if (const uint32_t err = ResolveChild(dirFid, name, childComps))
    {
        return err;
    }
    std::wstring widePath;
    std::string utf8Path;
    if (!BuildWin32Path(*dirFid.root, childComps, widePath, utf8Path))
    {
        return kLxEinval;
    }

    if (!::CreateDirectoryW(widePath.c_str(), nullptr))
    {
        return MapWin32ErrorToLinuxErrno(::GetLastError());
    }

    outQid = {kQtDir, 0, HashPath(utf8Path)};
    return 0;
}

uint32_t UnlinkChild(const FidState& dirFid, std::string_view name, uint32_t flags)
{
    std::vector<std::string> childComps;
    if (const uint32_t err = ResolveChild(dirFid, name, childComps))
    {
        return err;
    }
    std::wstring widePath;
    std::string utf8Path;
    if (!BuildWin32Path(*dirFid.root, childComps, widePath, utf8Path))
    {
        return kLxEinval;
    }

    const DWORD attrs = ::GetFileAttributesW(widePath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES)
    {
        return MapWin32ErrorToLinuxErrno(::GetLastError());
    }

    const bool isDir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if ((flags & kLxAtRemoveDir) != 0)
    {
        if (!isDir)
        {
            return kLxEnotdir;
        }
        if (!::RemoveDirectoryW(widePath.c_str()))
        {
            return MapWin32ErrorToLinuxErrno(::GetLastError());
        }
        return 0;
    }

    if (isDir)
    {
        return kLxEisdir;
    }

    if (!::DeleteFileW(widePath.c_str()))
    {
        const DWORD err = ::GetLastError();
        if (err == ERROR_ACCESS_DENIED && (attrs & FILE_ATTRIBUTE_READONLY) != 0)
        {
            ::SetFileAttributesW(widePath.c_str(), attrs & ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY));
            if (::DeleteFileW(widePath.c_str()))
            {
                return 0;
            }
            return MapWin32ErrorToLinuxErrno(::GetLastError());
        }
        return MapWin32ErrorToLinuxErrno(err);
    }
    return 0;
}

uint32_t RenamePath(
    const MountRoot& oldRoot,
    const std::vector<std::string>& oldComps,
    const MountRoot& newRoot,
    const std::vector<std::string>& newComps)
{
    std::wstring oldWide;
    std::string oldUtf8;
    std::wstring newWide;
    std::string newUtf8;
    if (!BuildWin32Path(oldRoot, oldComps, oldWide, oldUtf8) ||
        !BuildWin32Path(newRoot, newComps, newWide, newUtf8))
    {
        return kLxEinval;
    }

    if (!::MoveFileExW(oldWide.c_str(), newWide.c_str(), MOVEFILE_REPLACE_EXISTING))
    {
        const DWORD err = ::GetLastError();
        if (err == ERROR_ACCESS_DENIED)
        {
            const DWORD dstAttrs = ::GetFileAttributesW(newWide.c_str());
            if (dstAttrs != INVALID_FILE_ATTRIBUTES &&
                (dstAttrs & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                (dstAttrs & FILE_ATTRIBUTE_READONLY) != 0)
            {
                ::SetFileAttributesW(newWide.c_str(), dstAttrs & ~static_cast<DWORD>(FILE_ATTRIBUTE_READONLY));
                if (::MoveFileExW(oldWide.c_str(), newWide.c_str(), MOVEFILE_REPLACE_EXISTING))
                {
                    return 0;
                }
                return MapWin32ErrorToLinuxErrno(::GetLastError());
            }
        }
        return MapWin32ErrorToLinuxErrno(err);
    }
    return 0;
}

uint32_t QueryStatFs(const MountRoot& root, StatFsInfo& out)
{
    ULARGE_INTEGER freeAvail{};
    ULARGE_INTEGER totalBytes{};
    ULARGE_INTEGER totalFree{};
    const std::wstring prefixed = ApplyWin32LongPathPrefix(root.rootWide);
    if (!::GetDiskFreeSpaceExW(prefixed.c_str(), &freeAvail, &totalBytes, &totalFree))
    {
        return MapWin32ErrorToLinuxErrno(::GetLastError());
    }

    out = StatFsInfo{};
    out.blocks = totalBytes.QuadPart / out.bsize;
    out.bfree = totalFree.QuadPart / out.bsize;
    out.bavail = freeAvail.QuadPart / out.bsize;
    out.fsid = HashPath(root.rootUtf8);
    return 0;
}

uint32_t FlushOpenFile(FidState& fid)
{
    if (!fid.isOpen || fid.isDirectory || fid.hFile == INVALID_HANDLE_VALUE)
    {
        return 0;
    }
    if (!::FlushFileBuffers(fid.hFile))
    {
        const DWORD err = ::GetLastError();
        if (err == ERROR_ACCESS_DENIED)
        {
            // fsync on a read-only handle succeeds on Linux.
            return 0;
        }
        return MapWin32ErrorToLinuxErrno(err);
    }
    return 0;
}

uint32_t ReadSymlinkTarget(const FidState& /*fid*/, std::string& /*targetOut*/)
{
    return kLxEinval;
}

#else // POSIX backend (macOS / Linux)

uint64_t FileId(ino_t inode, std::string_view path) noexcept
{
    return inode != 0 ? static_cast<uint64_t>(inode) : HashPath(path);
}

uint32_t ResolveAttachRoot(const std::string& posixRootDir, MountRoot& root)
{
    auto& target = root.rootUtf8;
    if (!posixRootDir.empty())
    {
        std::error_code ec;
        const std::filesystem::path baseCanonical = std::filesystem::weakly_canonical(posixRootDir, ec);
        if (ec)
        {
            return kLxEnoent;
        }

        // Strip any Windows drive prefix (e.g. "C:\..." from guest DrvFs mount) and map safely under posixRootDir.
        std::string_view sub = target;
        if (sub.size() >= 2 &&
            std::isalpha(static_cast<unsigned char>(sub[0])) &&
            sub[1] == ':')
        {
            sub.remove_prefix(2);
        }

        std::filesystem::path resolved = baseCanonical;
        while (!sub.empty())
        {
            const auto sep = sub.find_first_of("/\\");
            const auto part = sub.substr(0, sep);
            sub.remove_prefix(sep == std::string_view::npos ? sub.size() : sep + 1);
            if (part.empty() || part == ".")
            {
                continue;
            }
            if (part.find('\0') != std::string_view::npos)
            {
                return kLxEinval;
            }
            if (part == "..")
            {
                // Clamp to baseCanonical; never escape posixRootDir.
                if (resolved != baseCanonical)
                {
                    resolved = resolved.parent_path();
                }
                continue;
            }
            resolved /= std::string(part);
        }

        target = resolved.string();
    }
    else if (target.empty())
    {
        target = "/";
    }

    struct stat st{};
    if (::stat(target.c_str(), &st) != 0)
    {
        return MapPosixErrnoToLinuxErrno(errno);
    }
    if (!S_ISDIR(st.st_mode))
    {
        return kLxEnotdir;
    }

    // Strip redundant trailing slash unless root "/".
    while (target.size() > 1 && target.back() == '/')
    {
        target.pop_back();
    }

    return 0;
}

uint32_t QueryPathAttr(const MountRoot& root, const std::vector<std::string>& comps, FileAttr& out)
{
    const std::string fullPath = BuildNativePathUtf8(root, comps);
    struct stat st{};
    if (::lstat(fullPath.c_str(), &st) != 0)
    {
        return MapPosixErrnoToLinuxErrno(errno);
    }

    out = FileAttr{};
    out.qid.path = FileId(st.st_ino, fullPath);

    const uint32_t perm = static_cast<uint32_t>(st.st_mode) & 07777u;
    if (S_ISDIR(st.st_mode))
    {
        out.qid.type = kQtDir;
        out.mode = kLxSIfdir | perm;
    }
    else if (S_ISLNK(st.st_mode))
    {
        out.qid.type = kQtSymlink;
        out.mode = kLxSIflnk | 0777u;
    }
    else
    {
        out.qid.type = kQtFile;
        out.mode = kLxSIfreg | perm;
    }

    out.uid = root.defaultUid;
    out.gid = root.defaultGid;
    out.nlink = static_cast<uint64_t>(st.st_nlink);
    out.size = (st.st_size >= 0) ? static_cast<uint64_t>(st.st_size) : 0ULL;
    out.blocks = (st.st_blocks >= 0) ? static_cast<uint64_t>(st.st_blocks) : ((out.size + 511ULL) / 512ULL);

    const auto copyTime = [](const timespec& time, uint64_t& sec, uint64_t& nsec) {
        sec = time.tv_sec >= 0 ? static_cast<uint64_t>(time.tv_sec) : 0;
        nsec = time.tv_nsec >= 0 ? static_cast<uint64_t>(time.tv_nsec) : 0;
    };
#if defined(__APPLE__)
    copyTime(st.st_atimespec, out.atimeSec, out.atimeNsec);
    copyTime(st.st_mtimespec, out.mtimeSec, out.mtimeNsec);
    copyTime(st.st_ctimespec, out.ctimeSec, out.ctimeNsec);
#else
    copyTime(st.st_atim, out.atimeSec, out.atimeNsec);
    copyTime(st.st_mtim, out.mtimeSec, out.mtimeNsec);
    copyTime(st.st_ctim, out.ctimeSec, out.ctimeNsec);
#endif
    return 0;
}

uint32_t ApplySetAttr(
    FidState& fid,
    uint32_t valid,
    uint32_t mode,
    uint64_t size,
    uint64_t atimeSec,
    uint64_t atimeNsec,
    uint64_t mtimeSec,
    uint64_t mtimeNsec)
{
    const std::string fullPath = BuildNativePathUtf8(*fid.root, fid.relComponents);
    struct stat st{};
    if (::lstat(fullPath.c_str(), &st) != 0)
    {
        return MapPosixErrnoToLinuxErrno(errno);
    }

    if ((valid & kSetAttrSize) != 0)
    {
        if (S_ISDIR(st.st_mode))
        {
            return kLxEisdir;
        }
        if (S_ISLNK(st.st_mode))
        {
            return kLxEloop;
        }
        if (size > static_cast<uint64_t>(std::numeric_limits<off_t>::max()))
        {
            return kLxEinval;
        }
        const bool canFtruncate = fid.isOpen && fid.fd >= 0 &&
                                  ((fid.openFlags & kOpenAccessMask) == kOpenWriteOnly ||
                                   (fid.openFlags & kOpenAccessMask) == kOpenReadWrite);
        const int rc = canFtruncate
                           ? ::ftruncate(fid.fd, static_cast<off_t>(size))
                           : ::truncate(fullPath.c_str(), static_cast<off_t>(size));
        if (rc != 0)
        {
            return MapPosixErrnoToLinuxErrno(errno);
        }
    }

    if ((valid & (kSetAttrAtime | kSetAttrMtime)) != 0)
    {
        struct timespec times[2]{};
        times[0].tv_sec = 0;
        times[0].tv_nsec = UTIME_OMIT;
        times[1].tv_sec = 0;
        times[1].tv_nsec = UTIME_OMIT;

        if ((valid & kSetAttrAtime) != 0)
        {
            if ((valid & kSetAttrAtimeSet) != 0)
            {
                times[0].tv_sec = static_cast<time_t>(atimeSec);
                times[0].tv_nsec = static_cast<long>(std::min<uint64_t>(atimeNsec, 999999999ULL));
            }
            else
            {
                times[0].tv_nsec = UTIME_NOW;
            }
        }

        if ((valid & kSetAttrMtime) != 0)
        {
            if ((valid & kSetAttrMtimeSet) != 0)
            {
                times[1].tv_sec = static_cast<time_t>(mtimeSec);
                times[1].tv_nsec = static_cast<long>(std::min<uint64_t>(mtimeNsec, 999999999ULL));
            }
            else
            {
                times[1].tv_nsec = UTIME_NOW;
            }
        }

        if (::utimensat(AT_FDCWD, fullPath.c_str(), times, AT_SYMLINK_NOFOLLOW) != 0)
        {
            return MapPosixErrnoToLinuxErrno(errno);
        }
    }

    if ((valid & kSetAttrMode) != 0 && !S_ISLNK(st.st_mode))
    {
        if (::chmod(fullPath.c_str(), static_cast<mode_t>(mode & 0777u)) != 0)
        {
            return MapPosixErrnoToLinuxErrno(errno);
        }
    }

    (void)kSetAttrUid;
    (void)kSetAttrGid;
    (void)kSetAttrCtime;
    return 0;
}

uint32_t OpenRegularFile(
    FidState& fid,
    const std::vector<std::string>& components,
    uint32_t flags,
    std::optional<uint32_t> createMode,
    Qid& outQid)
{
    int posixFlags = O_NOFOLLOW;
    switch (flags & kOpenAccessMask)
    {
    case kOpenReadOnly: posixFlags |= O_RDONLY; break;
    case kOpenWriteOnly: posixFlags |= O_WRONLY; break;
    case kOpenReadWrite: posixFlags |= O_RDWR; break;
    default: return kLxEinval;
    }

    if (createMode)
    {
        posixFlags |= O_CREAT;
        if ((flags & kOpenExclusive) != 0)
        {
            posixFlags |= O_EXCL;
        }
    }
    if ((flags & kOpenTruncate) != 0)
    {
        posixFlags |= O_TRUNC;
    }
    if ((flags & kOpenAppend) != 0)
    {
        posixFlags |= O_APPEND;
    }

    const std::string fullPath = BuildNativePathUtf8(*fid.root, components);
    const int fd = ::open(fullPath.c_str(), posixFlags, static_cast<mode_t>(createMode.value_or(0) & 0777u));
    if (fd < 0)
    {
        return MapPosixErrnoToLinuxErrno(errno);
    }

    fid.fd = fd;
    if (createMode)
    {
        struct stat st{};
        const uint64_t ino = ::fstat(fd, &st) == 0 ? FileId(st.st_ino, fullPath) : HashPath(fullPath);
        outQid = {kQtFile, 0, ino};
    }
    fid.isOpen = true;
    fid.openFlags = flags;
    return 0;
}

uint32_t ReadOpenFile(FidState& fid, uint64_t offset, uint8_t* dst, uint32_t count, uint32_t& bytesReadOut)
{
    bytesReadOut = 0;
    if (count == 0)
    {
        return 0;
    }
    if (offset > static_cast<uint64_t>(std::numeric_limits<off_t>::max()))
    {
        return kLxEinval;
    }

    ssize_t n = 0;
    do
    {
        n = ::pread(fid.fd, dst, static_cast<size_t>(count), static_cast<off_t>(offset));
    } while (n < 0 && errno == EINTR);

    if (n < 0)
    {
        return MapPosixErrnoToLinuxErrno(errno);
    }
    bytesReadOut = static_cast<uint32_t>(n);
    return 0;
}

uint32_t WriteOpenFile(
    FidState& fid,
    uint64_t offset,
    const uint8_t* src,
    uint32_t count,
    uint32_t& bytesWrittenOut)
{
    bytesWrittenOut = 0;
    if (count == 0)
    {
        return 0;
    }

    ssize_t n = 0;
    if ((fid.openFlags & kOpenAppend) != 0)
    {
        do
        {
            n = ::write(fid.fd, src, static_cast<size_t>(count));
        } while (n < 0 && errno == EINTR);
    }
    else
    {
        if (offset > static_cast<uint64_t>(std::numeric_limits<off_t>::max()))
        {
            return kLxEinval;
        }
        do
        {
            n = ::pwrite(fid.fd, src, static_cast<size_t>(count), static_cast<off_t>(offset));
        } while (n < 0 && errno == EINTR);
    }

    if (n < 0)
    {
        return MapPosixErrnoToLinuxErrno(errno);
    }
    bytesWrittenOut = static_cast<uint32_t>(n);
    return 0;
}

uint32_t SnapshotDirectory(FidState& fid)
{
    const std::string fullDir = BuildNativePathUtf8(*fid.root, fid.relComponents);
    DIR* dir = ::opendir(fullDir.c_str());
    if (!dir)
    {
        return MapPosixErrnoToLinuxErrno(errno);
    }

    BeginDirectorySnapshot(fid);

    errno = 0;
    struct dirent* ent = nullptr;
    while ((ent = ::readdir(dir)) != nullptr)
    {
        const std::string_view name(ent->d_name);
        if (name == "." || name == "..")
        {
            continue;
        }

        std::string childPath = fullDir;
        AppendPathComponent(childPath, name);
        struct stat st{};
        if (::lstat(childPath.c_str(), &st) == 0)
        {
            fid.dirEntries.push_back(MakeDirEntry(
                std::string(name), FileId(st.st_ino, childPath), S_ISDIR(st.st_mode), S_ISLNK(st.st_mode)));
        }
        else
        {
            const uint64_t id = FileId(ent->d_ino, childPath);
            fid.dirEntries.push_back({{kQtFile, 0, id}, kLxDtUnknown, std::string(name)});
        }
        errno = 0;
    }

    const int readErr = errno;
    ::closedir(dir);
    if (readErr != 0)
    {
        return MapPosixErrnoToLinuxErrno(readErr);
    }

    return 0;
}

uint32_t CreateDirectoryChild(
    const FidState& dirFid,
    std::string_view name,
    uint32_t mode,
    Qid& outQid)
{
    std::vector<std::string> childComps;
    if (const uint32_t err = ResolveChild(dirFid, name, childComps))
    {
        return err;
    }
    const std::string fullPath = BuildNativePathUtf8(*dirFid.root, childComps);

    const mode_t dirMode = static_cast<mode_t>((mode & 0777u) != 0 ? (mode & 0777u) : 0755u);
    if (::mkdir(fullPath.c_str(), dirMode) != 0)
    {
        return MapPosixErrnoToLinuxErrno(errno);
    }

    FileAttr createdAttr{};
    const uint32_t attrErr = QueryPathAttr(*dirFid.root, childComps, createdAttr);
    if (attrErr != 0)
    {
        return attrErr;
    }
    outQid = createdAttr.qid;
    return 0;
}

uint32_t UnlinkChild(const FidState& dirFid, std::string_view name, uint32_t flags)
{
    std::vector<std::string> childComps;
    if (const uint32_t err = ResolveChild(dirFid, name, childComps))
    {
        return err;
    }
    const std::string fullPath = BuildNativePathUtf8(*dirFid.root, childComps);

    if ((flags & kLxAtRemoveDir) != 0)
    {
        if (::rmdir(fullPath.c_str()) != 0)
        {
            return MapPosixErrnoToLinuxErrno(errno);
        }
        return 0;
    }

    if (::unlink(fullPath.c_str()) != 0)
    {
        const int err = errno;
        // macOS returns EPERM when unlink() is called on a directory; Linux expects EISDIR.
        if (err == EPERM)
        {
            struct stat st{};
            if (::lstat(fullPath.c_str(), &st) == 0 && S_ISDIR(st.st_mode))
            {
                return kLxEisdir;
            }
        }
        return MapPosixErrnoToLinuxErrno(err);
    }
    return 0;
}

uint32_t RenamePath(
    const MountRoot& oldRoot,
    const std::vector<std::string>& oldComps,
    const MountRoot& newRoot,
    const std::vector<std::string>& newComps)
{
    const std::string oldPath = BuildNativePathUtf8(oldRoot, oldComps);
    const std::string newPath = BuildNativePathUtf8(newRoot, newComps);
    if (::rename(oldPath.c_str(), newPath.c_str()) != 0)
    {
        return MapPosixErrnoToLinuxErrno(errno);
    }
    return 0;
}

uint32_t QueryStatFs(const MountRoot& root, StatFsInfo& out)
{
    struct statvfs sv{};
    if (::statvfs(root.rootUtf8.c_str(), &sv) != 0)
    {
        return MapPosixErrnoToLinuxErrno(errno);
    }

    const uint64_t frsize = (sv.f_frsize > 0) ? static_cast<uint64_t>(sv.f_frsize)
                                              : static_cast<uint64_t>(sv.f_bsize);
    out = StatFsInfo{};
    out.bsize = (frsize > 0 && frsize <= 0xFFFFFFFFULL) ? static_cast<uint32_t>(frsize) : 4096u;
    out.blocks = static_cast<uint64_t>(sv.f_blocks);
    out.bfree = static_cast<uint64_t>(sv.f_bfree);
    out.bavail = static_cast<uint64_t>(sv.f_bavail);
    out.files = static_cast<uint64_t>(sv.f_files);
    out.ffree = static_cast<uint64_t>(sv.f_ffree);
    out.fsid = static_cast<uint64_t>(sv.f_fsid);
    out.namelen = (sv.f_namemax > 0 && sv.f_namemax <= 0xFFFFFFFFULL)
                      ? static_cast<uint32_t>(sv.f_namemax)
                      : 255u;
    return 0;
}

uint32_t FlushOpenFile(FidState& fid)
{
    if (!fid.isOpen || fid.isDirectory || fid.fd < 0)
    {
        return 0;
    }
    if (::fsync(fid.fd) != 0)
    {
        const int err = errno;
        if (err == EINVAL || err == EROFS)
        {
            return 0;
        }
        return MapPosixErrnoToLinuxErrno(err);
    }
    return 0;
}

uint32_t ReadSymlinkTarget(const FidState& fid, std::string& targetOut)
{
    const std::string fullPath = BuildNativePathUtf8(*fid.root, fid.relComponents);
    std::array<char, 4096> buf{};
    const ssize_t n = ::readlink(fullPath.c_str(), buf.data(), buf.size());
    if (n < 0)
    {
        return MapPosixErrnoToLinuxErrno(errno);
    }
    targetOut.assign(buf.data(), static_cast<size_t>(n));
    return 0;
}

#endif

uint32_t OpenExistingFid(FidState& fid, uint32_t flags, Qid& outQid)
{
    FileAttr attr{};
    const uint32_t attrErr = QueryPathAttr(*fid.root, fid.relComponents, attr);
    if (attrErr != 0)
    {
        return attrErr;
    }

    const uint32_t acc = flags & kOpenAccessMask;
    if (attr.qid.type == kQtDir)
    {
        if (acc == kOpenWriteOnly || acc == kOpenReadWrite)
        {
            return kLxEisdir;
        }
        fid.isOpen = true;
        fid.isDirectory = true;
        fid.openFlags = flags;
        fid.dirSnapshotValid = false;
        outQid = attr.qid;
        return 0;
    }

    if ((flags & kOpenDirectory) != 0)
    {
        return kLxEnotdir;
    }
    if (attr.qid.type == kQtSymlink)
    {
        return kLxEloop;
    }

    outQid = attr.qid;
    return OpenRegularFile(fid, fid.relComponents, flags, std::nullopt, outQid);
}

// ============================================================================
// Per-Connection 9P2000.L Session State Machine
// ============================================================================

class Plan9Connection
{
public:
    Plan9Connection(NativeSocket sock, const std::string& posixRootDir, const std::atomic<bool>& stopped)
        : m_sock(sock), m_posixRootDir(posixRootDir), m_stopped(stopped)
    {
    }

    void Run()
    {
        std::vector<uint8_t> reqBuf(kMaxMsize);
        std::vector<uint8_t> respBuf;
        respBuf.reserve(kMaxMsize);

        while (!m_stopped.load(std::memory_order_acquire))
        {
            if (!RecvExact(m_sock, reqBuf.data(), 4, m_stopped))
            {
                break;
            }

            const uint32_t frameSize = DecodeLittleEndian<uint32_t>(reqBuf.data());
            if (frameSize < kHeaderSize || frameSize > m_msize)
            {
                // Malformed or oversized frame: reject immediately by terminating connection.
                break;
            }

            if (!RecvExact(m_sock, reqBuf.data() + 4, frameSize - 4, m_stopped))
            {
                break;
            }

            const uint8_t msgType = reqBuf[4];
            const uint16_t tag = DecodeLittleEndian<uint16_t>(reqBuf.data() + 5);

            WireReader reader(reqBuf.data() + kHeaderSize, frameSize - kHeaderSize);
            WireWriter writer(respBuf, m_msize);

            // Every successful 9P reply uses its request's type + 1 and echoes its tag.
            writer.Begin(static_cast<uint8_t>(msgType + 1u), tag);
            const uint32_t err = Dispatch(msgType, reader, writer);
            if (err != 0)
            {
                writer.Begin(kRlerror, tag);
                (void)writer.Write(err);
            }
            writer.Finalize();

            if (!SendAll(m_sock, respBuf.data(), respBuf.size()))
            {
                break;
            }
        }

        m_fids.clear();
    }

private:
    uint32_t IoUnit() const noexcept
    {
        return m_msize - kIoHeaderOverhead;
    }

    FidState* FindFid(uint32_t fid) noexcept
    {
        const auto it = m_fids.find(fid);
        return it != m_fids.end() ? &it->second : nullptr;
    }

    uint32_t Dispatch(uint8_t msgType, WireReader& reader, WireWriter& writer)
    {
        switch (msgType)
        {
        case kTversion:
            return HandleVersion(reader, writer);
        case kTattach:
            return HandleAttach(reader, writer);
        case kTflush:
            return HandleFlush(reader);
        case kTwalk:
            return HandleWalk(reader, writer);
        case kTgetattr:
            return HandleGetAttr(reader, writer);
        case kTsetattr:
            return HandleSetAttr(reader);
        case kTlopen:
            return HandleLopen(reader, writer);
        case kTlcreate:
            return HandleLcreate(reader, writer);
        case kTread:
            return HandleRead(reader, writer);
        case kTwrite:
            return HandleWrite(reader, writer);
        case kTreaddir:
            return HandleReadDir(reader, writer);
        case kTmkdir:
            return HandleMkdir(reader, writer);
        case kTunlinkat:
            return HandleUnlinkAt(reader);
        case kTrenameat:
            return HandleRenameAt(reader);
        case kTrename:
            return HandleRename(reader);
        case kTremove:
            return HandleRemove(reader);
        case kTstatfs:
            return HandleStatFs(reader, writer);
        case kTfsync:
            return HandleFsync(reader);
        case kTclunk:
            return HandleClunk(reader);
        case kTreadlink:
            return HandleReadLink(reader, writer);
        case kTlock:
            return HandleLock(reader, writer);
        case kTgetlock:
            return HandleGetLock(reader, writer);
        default:
            // Includes Tauth and unsupported extended-attribute requests.
            return kLxEopnotsupp;
        }
    }

    uint32_t HandleVersion(WireReader& reader, WireWriter& writer)
    {
        uint32_t reqMsize = 0;
        std::string_view version;
        if (!reader.Read(reqMsize, version))
        {
            return kLxEinval;
        }

        // Per 9P spec, Tversion resets all open fids and session state.
        m_fids.clear();

        if (reqMsize < kMinMsize)
        {
            return kLxEinval;
        }

        const uint32_t negotiated = std::min(reqMsize, kMaxMsize);
        m_msize = negotiated;

        std::string_view replyVer = kProtocolVersionUnknown;
        if (version == kProtocolVersion9P2000L)
        {
            replyVer = kProtocolVersion9P2000L;
        }

        if (!writer.Write(negotiated, replyVer))
        {
            return kLxEio;
        }
        return 0;
    }

    uint32_t HandleAttach(WireReader& reader, WireWriter& writer)
    {
        uint32_t fid = 0;
        uint32_t afid = 0;
        std::string_view uname;
        std::string_view aname;
        uint32_t nUname = 0;
        if (!reader.Read(fid, afid, uname, aname, nUname))
        {
            return kLxEinval;
        }

        if (fid == kNoFid || m_fids.contains(fid))
        {
            return kLxEinval;
        }

        auto root = std::make_shared<MountRoot>();
        root->defaultUid = nUname == kNoFid ? 0u : nUname;
        ParseAttachAname(aname, *root);
        const uint32_t rootErr = ResolveAttachRoot(m_posixRootDir, *root);
        if (rootErr != 0)
        {
            return rootErr;
        }

        FileAttr rootAttr{};
        const uint32_t attrErr = QueryPathAttr(*root, {}, rootAttr);
        if (attrErr != 0)
        {
            return attrErr;
        }

        m_fids[fid].root = std::move(root);

        return writer.Write(rootAttr.qid) ? 0u : kLxEio;
    }

    uint32_t HandleFlush(WireReader& reader)
    {
        uint16_t oldtag = 0;
        return reader.Read(oldtag) ? 0u : kLxEinval;
    }

    uint32_t HandleWalk(WireReader& reader, WireWriter& writer)
    {
        uint32_t fidNum = 0;
        uint32_t newFidNum = 0;
        uint16_t nwname = 0;
        if (!reader.Read(fidNum, newFidNum, nwname))
        {
            return kLxEinval;
        }

        if (newFidNum == kNoFid)
        {
            return kLxEinval;
        }
        if (kHeaderSize + 2u + (static_cast<uint32_t>(nwname) * kQidSize) > m_msize)
        {
            return kLxEinval;
        }

        std::vector<std::string_view> names;
        names.reserve(nwname);
        for (uint16_t i = 0; i < nwname; ++i)
        {
            std::string_view comp;
            if (!reader.Read(comp))
            {
                return kLxEinval;
            }
            if (HasInvalidComponentChars(comp))
            {
                return kLxEinval;
            }
            names.push_back(comp);
        }

        FidState* srcFid = FindFid(fidNum);
        if (!srcFid)
        {
            return kLxEbadf;
        }
        if (newFidNum != fidNum && m_fids.contains(newFidNum))
        {
            return kLxEinval;
        }

        std::vector<std::string> walkComps = srcFid->relComponents;
        std::vector<Qid> wqids;
        wqids.reserve(nwname);

        if (nwname > 0)
        {
            FileAttr curAttr{};
            const uint32_t startErr = QueryPathAttr(*srcFid->root, walkComps, curAttr);
            if (startErr != 0)
            {
                return startErr;
            }

            for (size_t i = 0; i < names.size(); ++i)
            {
                if (curAttr.qid.type != kQtDir)
                {
                    if (i == 0)
                    {
                        return kLxEnotdir;
                    }
                    break;
                }

                const std::string_view comp = names[i];
                if (comp == ".")
                {
                    // Stay on current directory.
                }
                else if (comp == "..")
                {
                    // Root-clamped "..": never escapes mount root.
                    if (!walkComps.empty())
                    {
                        walkComps.pop_back();
                    }
                }
                else
                {
                    walkComps.emplace_back(comp);
                }

                FileAttr nextAttr{};
                const uint32_t stepErr = QueryPathAttr(*srcFid->root, walkComps, nextAttr);
                if (stepErr != 0)
                {
                    if (i == 0)
                    {
                        return stepErr;
                    }
                    break;
                }
                wqids.push_back(nextAttr.qid);
                curAttr = nextAttr;
            }
        }

        if (wqids.size() == nwname)
        {
            if (newFidNum == fidNum)
            {
                if (nwname > 0)
                {
                    srcFid->CloseHandleOnly();
                    srcFid->relComponents = std::move(walkComps);
                }
            }
            else
            {
                auto& cloned = m_fids[newFidNum];
                cloned.root = srcFid->root;
                cloned.relComponents = std::move(walkComps);
            }
        }

        if (!writer.Write(static_cast<uint16_t>(wqids.size())))
        {
            return kLxEio;
        }
        for (const Qid& q : wqids)
        {
            if (!writer.Write(q))
            {
                return kLxEio;
            }
        }
        return 0;
    }

    uint32_t HandleGetAttr(WireReader& reader, WireWriter& writer)
    {
        uint32_t fidNum = 0;
        uint64_t requestMask = 0;
        if (!reader.Read(fidNum, requestMask))
        {
            return kLxEinval;
        }

        FidState* fid = FindFid(fidNum);
        if (!fid)
        {
            return kLxEbadf;
        }

        FileAttr attr{};
        const uint32_t err = QueryPathAttr(*fid->root, fid->relComponents, attr);
        if (err != 0)
        {
            return err;
        }

        const uint64_t valid = requestMask & kGetAttrBasicMask;

        const bool ok = writer.Write(
            valid, attr.qid, attr.mode, attr.uid, attr.gid,
            attr.nlink, attr.rdev, attr.size, attr.blksize, attr.blocks,
            attr.atimeSec, attr.atimeNsec, attr.mtimeSec, attr.mtimeNsec, attr.ctimeSec, attr.ctimeNsec,
            uint64_t{0}, uint64_t{0}, // btime_sec, btime_nsec
            uint64_t{0}, uint64_t{0}); // gen, data_version
        return ok ? 0u : kLxEio;
    }

    uint32_t HandleSetAttr(WireReader& reader)
    {
        uint32_t fidNum = 0;
        uint32_t valid = 0;
        uint32_t mode = 0;
        uint32_t uid = 0;
        uint32_t gid = 0;
        uint64_t size = 0;
        uint64_t atimeSec = 0;
        uint64_t atimeNsec = 0;
        uint64_t mtimeSec = 0;
        uint64_t mtimeNsec = 0;
        if (!reader.Read(fidNum, valid, mode, uid, gid, size, atimeSec, atimeNsec, mtimeSec, mtimeNsec))
        {
            return kLxEinval;
        }

        FidState* fid = FindFid(fidNum);
        if (!fid)
        {
            return kLxEbadf;
        }

        return ApplySetAttr(*fid, valid, mode, size, atimeSec, atimeNsec, mtimeSec, mtimeNsec);
    }

    uint32_t HandleLopen(WireReader& reader, WireWriter& writer)
    {
        uint32_t fidNum = 0;
        uint32_t flags = 0;
        if (!reader.Read(fidNum, flags))
        {
            return kLxEinval;
        }

        FidState* fid = FindFid(fidNum);
        if (!fid)
        {
            return kLxEbadf;
        }
        if (fid->isOpen)
        {
            return kLxEinval;
        }

        Qid qid{};
        const uint32_t err = OpenExistingFid(*fid, flags, qid);
        if (err != 0)
        {
            return err;
        }

        return writer.Write(qid, IoUnit()) ? 0u : kLxEio;
    }

    uint32_t HandleLcreate(WireReader& reader, WireWriter& writer)
    {
        uint32_t fidNum = 0;
        std::string_view name;
        uint32_t flags = 0;
        uint32_t mode = 0;
        uint32_t gid = 0;
        if (!reader.Read(fidNum, name, flags, mode, gid))
        {
            return kLxEinval;
        }

        if (!IsValidChildName(name))
        {
            return kLxEinval;
        }

        FidState* fid = FindFid(fidNum);
        if (!fid)
        {
            return kLxEbadf;
        }
        if (fid->isOpen)
        {
            return kLxEinval;
        }

        std::vector<std::string> childComps;
        if (const uint32_t err = ResolveChild(*fid, name, childComps))
        {
            return err;
        }
        Qid qid{};
        if (const uint32_t err = OpenRegularFile(*fid, childComps, flags, mode, qid))
        {
            return err;
        }
        fid->relComponents = std::move(childComps);

        return writer.Write(qid, IoUnit()) ? 0u : kLxEio;
    }

    uint32_t HandleRead(WireReader& reader, WireWriter& writer)
    {
        uint32_t fidNum = 0;
        uint64_t offset = 0;
        uint32_t count = 0;
        if (!reader.Read(fidNum, offset, count))
        {
            return kLxEinval;
        }

        FidState* fid = FindFid(fidNum);
        if (!fid || !fid->isOpen)
        {
            return kLxEbadf;
        }
        if (fid->isDirectory)
        {
            return kLxEisdir;
        }
        if ((fid->openFlags & kOpenAccessMask) == kOpenWriteOnly)
        {
            return kLxEbadf;
        }

        const uint32_t maxPayload = m_msize - kHeaderSize - 4u;
        const uint32_t clampedCount = std::min(count, maxPayload);

        const size_t countOffset = writer.Size();
        if (!writer.Write(uint32_t{0}))
        {
            return kLxEio;
        }

        uint8_t* dst = writer.ReserveTail(clampedCount);
        if (clampedCount > 0 && !dst)
        {
            return kLxEio;
        }

        uint32_t bytesRead = 0;
        const uint32_t err = ReadOpenFile(*fid, offset, dst, clampedCount, bytesRead);
        if (err != 0)
        {
            return err;
        }

        writer.PatchU32(countOffset, bytesRead);
        writer.Truncate(countOffset + 4u + bytesRead);
        return 0;
    }

    uint32_t HandleWrite(WireReader& reader, WireWriter& writer)
    {
        uint32_t fidNum = 0;
        uint64_t offset = 0;
        uint32_t count = 0;
        if (!reader.Read(fidNum, offset, count))
        {
            return kLxEinval;
        }

        const uint8_t* data = nullptr;
        if (!reader.ReadBytes(count, data))
        {
            return kLxEinval;
        }

        FidState* fid = FindFid(fidNum);
        if (!fid || !fid->isOpen)
        {
            return kLxEbadf;
        }
        if (fid->isDirectory)
        {
            return kLxEisdir;
        }
        if ((fid->openFlags & kOpenAccessMask) == kOpenReadOnly)
        {
            return kLxEbadf;
        }

        uint32_t bytesWritten = 0;
        const uint32_t err = WriteOpenFile(*fid, offset, data, count, bytesWritten);
        if (err != 0)
        {
            return err;
        }

        return writer.Write(bytesWritten) ? 0u : kLxEio;
    }

    uint32_t HandleReadDir(WireReader& reader, WireWriter& writer)
    {
        uint32_t fidNum = 0;
        uint64_t offset = 0;
        uint32_t count = 0;
        if (!reader.Read(fidNum, offset, count))
        {
            return kLxEinval;
        }

        FidState* fid = FindFid(fidNum);
        if (!fid || !fid->isOpen)
        {
            return kLxEbadf;
        }
        if (!fid->isDirectory)
        {
            return kLxEnotdir;
        }

        if (offset == 0 || !fid->dirSnapshotValid)
        {
            const uint32_t snapErr = SnapshotDirectory(*fid);
            if (snapErr != 0)
            {
                return snapErr;
            }
            fid->dirSnapshotValid = true;
        }

        const uint32_t maxPayload = m_msize - kHeaderSize - 4u;
        const uint32_t maxBytes = std::min(count, maxPayload);

        const size_t countOffset = writer.Size();
        if (!writer.Write(uint32_t{0}))
        {
            return kLxEio;
        }

        uint32_t bytesWritten = 0;
        if (offset < fid->dirEntries.size())
        {
            for (size_t idx = static_cast<size_t>(offset); idx < fid->dirEntries.size(); ++idx)
            {
                const DirEntrySnapshot& entry = fid->dirEntries[idx];
                if (entry.name.size() > std::numeric_limits<uint16_t>::max())
                {
                    continue;
                }
                const size_t entrySize = kQidSize + 8u + 1u + 2u + entry.name.size();
                if (bytesWritten + entrySize > maxBytes)
                {
                    if (bytesWritten == 0)
                    {
                        return kLxEinval;
                    }
                    break;
                }

                const uint64_t nextCookie = static_cast<uint64_t>(idx + 1);
                if (!writer.Write(entry.qid, nextCookie, entry.dtype, entry.name))
                {
                    break;
                }
                bytesWritten += static_cast<uint32_t>(entrySize);
            }
        }

        writer.PatchU32(countOffset, bytesWritten);
        return 0;
    }

    uint32_t HandleMkdir(WireReader& reader, WireWriter& writer)
    {
        uint32_t dfidNum = 0;
        std::string_view name;
        uint32_t mode = 0;
        uint32_t gid = 0;
        if (!reader.Read(dfidNum, name, mode, gid))
        {
            return kLxEinval;
        }

        if (!IsValidChildName(name))
        {
            return kLxEinval;
        }

        FidState* dfid = FindFid(dfidNum);
        if (!dfid)
        {
            return kLxEbadf;
        }

        Qid qid{};
        const uint32_t err = CreateDirectoryChild(*dfid, name, mode, qid);
        if (err != 0)
        {
            return err;
        }

        return writer.Write(qid) ? 0u : kLxEio;
    }

    uint32_t HandleUnlinkAt(WireReader& reader)
    {
        uint32_t dfidNum = 0;
        std::string_view name;
        uint32_t flags = 0;
        if (!reader.Read(dfidNum, name, flags))
        {
            return kLxEinval;
        }

        if (!IsValidChildName(name))
        {
            return kLxEinval;
        }

        FidState* dfid = FindFid(dfidNum);
        if (!dfid)
        {
            return kLxEbadf;
        }

        return UnlinkChild(*dfid, name, flags);
    }

    uint32_t HandleRenameAt(WireReader& reader)
    {
        uint32_t oldDirFidNum = 0;
        std::string_view oldName;
        uint32_t newDirFidNum = 0;
        std::string_view newName;
        if (!reader.Read(oldDirFidNum, oldName, newDirFidNum, newName))
        {
            return kLxEinval;
        }

        if (!IsValidChildName(oldName) || !IsValidChildName(newName))
        {
            return kLxEinval;
        }

        FidState* oldDir = FindFid(oldDirFidNum);
        FidState* newDir = FindFid(newDirFidNum);
        if (!oldDir || !newDir)
        {
            return kLxEbadf;
        }

        FileAttr oldDirAttr{};
        FileAttr newDirAttr{};
        const uint32_t oldErr = QueryPathAttr(*oldDir->root, oldDir->relComponents, oldDirAttr);
        if (oldErr != 0)
        {
            return oldErr;
        }
        const uint32_t newErr = QueryPathAttr(*newDir->root, newDir->relComponents, newDirAttr);
        if (newErr != 0)
        {
            return newErr;
        }
        if (oldDirAttr.qid.type != kQtDir || newDirAttr.qid.type != kQtDir)
        {
            return kLxEnotdir;
        }

        std::vector<std::string> oldComps = oldDir->relComponents;
        oldComps.emplace_back(oldName);
        std::vector<std::string> newComps = newDir->relComponents;
        newComps.emplace_back(newName);

        return RenamePath(*oldDir->root, oldComps, *newDir->root, newComps);
    }

    uint32_t HandleRename(WireReader& reader)
    {
        uint32_t fidNum = 0;
        uint32_t dfidNum = 0;
        std::string_view newName;
        if (!reader.Read(fidNum, dfidNum, newName))
        {
            return kLxEinval;
        }
        if (!IsValidChildName(newName))
        {
            return kLxEinval;
        }

        FidState* fid = FindFid(fidNum);
        FidState* dfid = FindFid(dfidNum);
        if (!fid || !dfid)
        {
            return kLxEbadf;
        }
        if (fid->relComponents.empty())
        {
            return kLxEbusy;
        }

        std::vector<std::string> newComps = dfid->relComponents;
        newComps.emplace_back(newName);

        const uint32_t err = RenamePath(*fid->root, fid->relComponents, *dfid->root, newComps);
        if (err != 0)
        {
            return err;
        }

        fid->root = dfid->root;
        fid->relComponents = std::move(newComps);

        return 0;
    }

    uint32_t HandleRemove(WireReader& reader)
    {
        uint32_t fidNum = 0;
        if (!reader.Read(fidNum))
        {
            return kLxEinval;
        }

        // Tremove clunks the fid even if removal fails.
        auto node = m_fids.extract(fidNum);
        if (node.empty())
        {
            return kLxEbadf;
        }
        auto& fid = node.mapped();
        fid.CloseHandleOnly();
        if (fid.relComponents.empty())
        {
            return kLxEperm;
        }

        FileAttr attr{};
        if (const auto err = QueryPathAttr(*fid.root, fid.relComponents, attr))
        {
            return err;
        }

        std::string leaf = std::move(fid.relComponents.back());
        fid.relComponents.pop_back();
        return UnlinkChild(fid, leaf, attr.qid.type == kQtDir ? kLxAtRemoveDir : 0u);
    }

    uint32_t HandleStatFs(WireReader& reader, WireWriter& writer)
    {
        uint32_t fidNum = 0;
        if (!reader.Read(fidNum))
        {
            return kLxEinval;
        }

        FidState* fid = FindFid(fidNum);
        if (!fid)
        {
            return kLxEbadf;
        }

        StatFsInfo info{};
        const uint32_t err = QueryStatFs(*fid->root, info);
        if (err != 0)
        {
            return err;
        }

        const bool ok = writer.Write(
            info.type, info.bsize, info.blocks, info.bfree, info.bavail,
            info.files, info.ffree, info.fsid, info.namelen);
        return ok ? 0u : kLxEio;
    }

    uint32_t HandleFsync(WireReader& reader)
    {
        uint32_t fidNum = 0;
        if (!reader.Read(fidNum))
        {
            return kLxEinval;
        }
        // The optional Linux datasync flag does not change this full flush.

        FidState* fid = FindFid(fidNum);
        if (!fid)
        {
            return kLxEbadf;
        }

        return FlushOpenFile(*fid);
    }

    uint32_t HandleClunk(WireReader& reader)
    {
        uint32_t fidNum = 0;
        if (!reader.Read(fidNum))
        {
            return kLxEinval;
        }

        return m_fids.erase(fidNum) ? 0u : kLxEinval;
    }

    uint32_t HandleReadLink(WireReader& reader, WireWriter& writer)
    {
        uint32_t fidNum = 0;
        if (!reader.Read(fidNum))
        {
            return kLxEinval;
        }

        FidState* fid = FindFid(fidNum);
        if (!fid)
        {
            return kLxEbadf;
        }

        std::string target;
        const uint32_t err = ReadSymlinkTarget(*fid, target);
        if (err != 0)
        {
            return err;
        }

        return writer.Write(target) ? 0u : kLxEnametoolong;
    }

    uint32_t HandleLock(WireReader& reader, WireWriter& writer)
    {
        uint32_t fidNum = 0;
        uint8_t lockType = 0;
        uint32_t flags = 0;
        uint64_t start = 0;
        uint64_t length = 0;
        uint32_t procId = 0;
        std::string_view clientId;
        if (!reader.Read(fidNum, lockType, flags, start, length, procId, clientId))
        {
            return kLxEinval;
        }

        if (!FindFid(fidNum))
        {
            return kLxEbadf;
        }

        return writer.Write(kLockStatusSuccess) ? 0u : kLxEio;
    }

    uint32_t HandleGetLock(WireReader& reader, WireWriter& writer)
    {
        uint32_t fidNum = 0;
        uint8_t lockType = 0;
        uint64_t start = 0;
        uint64_t length = 0;
        uint32_t procId = 0;
        std::string_view clientId;
        if (!reader.Read(fidNum, lockType, start, length, procId, clientId))
        {
            return kLxEinval;
        }

        if (!FindFid(fidNum))
        {
            return kLxEbadf;
        }

        return writer.Write(kLockTypeUnlock, start, length, procId, clientId) ? 0u : kLxEio;
    }

    NativeSocket m_sock = kInvalidSocket;
    const std::string& m_posixRootDir;
    const std::atomic<bool>& m_stopped;
    uint32_t m_msize = kMaxMsize;
    std::unordered_map<uint32_t, FidState> m_fids;
};

} // namespace

// ============================================================================
// Plan9Server Public API
// ============================================================================

Plan9Server::Plan9Server(std::string posixRootDir)
    : m_posixRootDir(std::move(posixRootDir))
{
}

Plan9Server::~Plan9Server()
{
    Stop();
}

void Plan9Server::HandleConnection(NativeSocket sock)
{
    if (sock == kInvalidSocket)
    {
        return;
    }

    {
        std::lock_guard<std::mutex> lock(m_socketsMutex);
        if (m_stopped.load(std::memory_order_acquire))
        {
            session::CloseNativeSocket(sock);
            return;
        }
        m_activeSockets.insert(sock);
    }

    sockets::EnableOption(sock, IPPROTO_TCP, TCP_NODELAY);

    Plan9Connection conn(sock, m_posixRootDir, m_stopped);
    conn.Run();

    {
        std::lock_guard<std::mutex> lock(m_socketsMutex);
        m_activeSockets.erase(sock);
    }
    session::CloseNativeSocket(sock);
}

void Plan9Server::Stop()
{
    std::lock_guard<std::mutex> lock(m_socketsMutex);
    m_stopped.store(true, std::memory_order_release);
    for (NativeSocket sock : m_activeSockets)
    {
        sockets::Shutdown(sock);
    }
}

} // namespace wsl::portable::vm
