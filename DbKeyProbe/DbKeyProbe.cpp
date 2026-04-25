#include <windows.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include "DbKeyProbe.h"

using std::array;
using std::string;
using std::vector;
using std::wstring;

namespace
{
constexpr DWORD kCheckLoginOffset = 0x2366538;
constexpr DWORD kSelfWxidOffset = 0x236607C;
constexpr DWORD kSelfFilePathOffset = 0x2385020;
constexpr size_t kKeySize = 32;
constexpr size_t kSaltSize = 16;
constexpr size_t kPageSize = 4096;
constexpr ULONGLONG kDefaultIter = 64000;
constexpr size_t kSearchBackBytes = 2000;
constexpr ULONG kSha1Size = 20;
constexpr size_t kSha1BlockSize = 64;
constexpr DWORD kWorkerIntervalMs = 1000;
constexpr int kMaxSearchFailures = 120;

const unsigned char kPhoneTypeIphone[] = {'i', 'p', 'h', 'o', 'n', 'e', '\0'};
const unsigned char kPhoneTypeAndroid[] = {'a', 'n', 'd', 'r', 'o', 'i', 'd', '\0'};
const unsigned char kPhoneTypeIpad[] = {'i', 'p', 'a', 'd', '\0'};
const unsigned char kMacTrailer[] = {0x01, 0x00, 0x00, 0x00};
const wchar_t kDefaultWeChatFilesPath[] = L"C:\\Users\\user\\My Documents\\WeChat Files";

enum class EnsureState
{
    kNotReady,
    kRetryableFailure,
    kDone
};

SRWLOCK g_probe_lock = SRWLOCK_INIT;
wstring g_cached_micro_msg_path;
string g_cached_key_hex;
LONG g_worker_started = 0;

class ScopedExclusiveLock
{
public:
    explicit ScopedExclusiveLock(SRWLOCK *lock) : lock_(lock)
    {
        AcquireSRWLockExclusive(lock_);
    }

    ~ScopedExclusiveLock()
    {
        ReleaseSRWLockExclusive(lock_);
    }

private:
    SRWLOCK *lock_;
};

int WfopenCompat(FILE **fp, const wchar_t *path, const wchar_t *mode)
{
#if defined(__MINGW32__)
    if (fp == NULL)
        return EINVAL;
    *fp = _wfopen(path, mode);
    return *fp == NULL ? errno : 0;
#else
    return _wfopen_s(fp, path, mode);
#endif
}

void DebugLog(const string &message)
{
    OutputDebugStringA(("DbKeyProbe: " + message + "\n").c_str());
}

DWORD GetWeChatWinBase()
{
    return static_cast<DWORD>(reinterpret_cast<uintptr_t>(GetModuleHandleA("WeChatWin.dll")));
}

bool IsWxLogin()
{
    DWORD base = GetWeChatWinBase();
    if (base == 0)
        return false;
    return *reinterpret_cast<BOOL *>(base + kCheckLoginOffset) != FALSE;
}

wstring Utf8ToUnicode(const char *text)
{
    if (text == NULL)
        return L"";
    int size = MultiByteToWideChar(CP_UTF8, 0, text, -1, NULL, 0);
    if (size <= 0)
        return L"";
    vector<wchar_t> buffer(static_cast<size_t>(size));
    MultiByteToWideChar(CP_UTF8, 0, text, -1, buffer.data(), size);
    return wstring(buffer.data());
}

string UnicodeToUtf8(const wchar_t *text)
{
    if (text == NULL)
        return "";
    int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, NULL, 0, NULL, FALSE);
    if (size <= 0)
        return "";
    vector<char> buffer(static_cast<size_t>(size));
    WideCharToMultiByte(CP_UTF8, 0, text, -1, buffer.data(), size, NULL, FALSE);
    return string(buffer.data());
}

wstring GetSelfWxid()
{
    DWORD addr = GetWeChatWinBase() + kSelfWxidOffset;
    string wxid;
    if (*reinterpret_cast<DWORD *>(addr + 0x14) == 0xF)
        wxid = string(reinterpret_cast<char *>(addr), *reinterpret_cast<int *>(addr + 0x10));
    else
        wxid = string(reinterpret_cast<char *>(*reinterpret_cast<DWORD *>(addr)), *reinterpret_cast<int *>(addr + 0x10));
    return Utf8ToUnicode(wxid.c_str());
}

wstring GetSelfFilePath()
{
    DWORD base = GetWeChatWinBase();
    if (base == 0)
        return L"";
    DWORD addr = *reinterpret_cast<DWORD *>(base + kSelfFilePathOffset);
    if (addr == 0)
        return L"";
    return wstring(reinterpret_cast<wchar_t *>(addr));
}

bool IsReadableProtection(DWORD protect)
{
    if ((protect & PAGE_GUARD) || (protect & PAGE_NOACCESS))
        return false;
    const DWORD access = protect & 0xFF;
    switch (access)
    {
    case PAGE_READONLY:
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        return true;
    default:
        return false;
    }
}

bool IsReadableRange(const void *ptr, size_t size)
{
    if (ptr == NULL || size == 0)
        return false;
    MEMORY_BASIC_INFORMATION mbi = {0};
    if (VirtualQuery(ptr, &mbi, sizeof(mbi)) == 0)
        return false;
    if (mbi.State != MEM_COMMIT || !IsReadableProtection(mbi.Protect))
        return false;
    uintptr_t begin = reinterpret_cast<uintptr_t>(ptr);
    uintptr_t end = begin + size;
    uintptr_t region_end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return end >= begin && end <= region_end;
}

bool TryReadMemory(uintptr_t address, void *buffer, size_t size)
{
    if (!IsReadableRange(reinterpret_cast<const void *>(address), size))
        return false;
    memcpy(buffer, reinterpret_cast<const void *>(address), size);
    return true;
}

bool FileExists(const wstring &path)
{
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

wstring NormalizePath(wstring path)
{
    std::replace(path.begin(), path.end(), L'/', L'\\');
    return path;
}

wstring TrimTrailingSlash(wstring path)
{
    while (path.length() > 3 && (path.back() == L'\\' || path.back() == L'/'))
        path.pop_back();
    return path;
}

wstring ParentDirectory(const wstring &path)
{
    size_t pos = path.find_last_of(L"\\/");
    if (pos == wstring::npos)
        return L"";
    return path.substr(0, pos);
}

bool EndsWithPathComponent(const wstring &path, const wstring &component)
{
    if (component.empty() || path.length() < component.length())
        return false;
    size_t offset = path.length() - component.length();
    if (path.compare(offset, component.length(), component) != 0)
        return false;
    return offset == 0 || path[offset - 1] == L'\\' || path[offset - 1] == L'/';
}

bool ReadFileText(const wstring &path, string &content)
{
    FILE *fp = NULL;
    if (WfopenCompat(&fp, path.c_str(), L"rb") != 0 || fp == NULL)
        return false;
    if (fseek(fp, 0, SEEK_END) != 0)
    {
        fclose(fp);
        return false;
    }
    long size = ftell(fp);
    if (size < 0)
    {
        fclose(fp);
        return false;
    }
    rewind(fp);
    content.resize(static_cast<size_t>(size));
    if (size > 0)
    {
        size_t read = fread(&content[0], 1, static_cast<size_t>(size), fp);
        if (read != static_cast<size_t>(size))
        {
            fclose(fp);
            return false;
        }
    }
    fclose(fp);
    return true;
}

bool WriteFileText(const wstring &path, const string &content)
{
    FILE *fp = NULL;
    if (WfopenCompat(&fp, path.c_str(), L"wb") != 0 || fp == NULL)
        return false;
    size_t written = fwrite(content.data(), 1, content.size(), fp);
    fclose(fp);
    return written == content.size();
}

string BytesToHex(const unsigned char *data, size_t len)
{
    static const char kHex[] = "0123456789abcdef";
    string hex;
    hex.reserve(len * 2);
    for (size_t i = 0; i < len; i++)
    {
        hex.push_back(kHex[(data[i] >> 4) & 0x0F]);
        hex.push_back(kHex[data[i] & 0x0F]);
    }
    return hex;
}

vector<unsigned char> HexToBytes(const string &hex)
{
    auto hex_value = [](char ch) -> int {
        if (ch >= '0' && ch <= '9')
            return ch - '0';
        if (ch >= 'a' && ch <= 'f')
            return ch - 'a' + 10;
        if (ch >= 'A' && ch <= 'F')
            return ch - 'A' + 10;
        return -1;
    };

    if (hex.length() % 2 != 0)
        return {};

    vector<unsigned char> bytes;
    bytes.reserve(hex.length() / 2);
    for (size_t i = 0; i < hex.length(); i += 2)
    {
        int high = hex_value(hex[i]);
        int low = hex_value(hex[i + 1]);
        if (high < 0 || low < 0)
            return {};
        bytes.push_back(static_cast<unsigned char>((high << 4) | low));
    }
    return bytes;
}

bool ExtractJsonStringValue(const string &content, const string &key, string &value)
{
    string marker = "\"" + key + "\"";
    size_t pos = content.find(marker);
    if (pos == string::npos)
        return false;
    pos = content.find(':', pos + marker.length());
    if (pos == string::npos)
        return false;
    pos = content.find('"', pos + 1);
    if (pos == string::npos)
        return false;
    pos++;

    string result;
    bool escaped = false;
    for (; pos < content.length(); pos++)
    {
        char ch = content[pos];
        if (escaped)
        {
            switch (ch)
            {
            case '\\':
            case '"':
            case '/':
                result.push_back(ch);
                break;
            case 'b':
                result.push_back('\b');
                break;
            case 'f':
                result.push_back('\f');
                break;
            case 'n':
                result.push_back('\n');
                break;
            case 'r':
                result.push_back('\r');
                break;
            case 't':
                result.push_back('\t');
                break;
            default:
                return false;
            }
            escaped = false;
            continue;
        }
        if (ch == '\\')
        {
            escaped = true;
            continue;
        }
        if (ch == '"')
        {
            value = result;
            return true;
        }
        result.push_back(ch);
    }
    return false;
}

string JsonEscape(const string &value)
{
    string escaped;
    escaped.reserve(value.length() + 8);
    for (char ch : value)
    {
        switch (ch)
        {
        case '\\':
            escaped += "\\\\";
            break;
        case '"':
            escaped += "\\\"";
            break;
        case '\b':
            escaped += "\\b";
            break;
        case '\f':
            escaped += "\\f";
            break;
        case '\n':
            escaped += "\\n";
            break;
        case '\r':
            escaped += "\\r";
            break;
        case '\t':
            escaped += "\\t";
            break;
        default:
            escaped.push_back(ch);
            break;
        }
    }
    return escaped;
}

uint32_t LeftRotate(uint32_t value, uint32_t bits)
{
    return (value << bits) | (value >> (32 - bits));
}

array<unsigned char, kSha1Size> Sha1Digest(const unsigned char *data, size_t len)
{
    vector<unsigned char> buffer;
    buffer.reserve(len + kSha1BlockSize);
    if (data != NULL && len > 0)
        buffer.insert(buffer.end(), data, data + len);

    uint64_t bit_length = static_cast<uint64_t>(len) * 8;
    buffer.push_back(0x80);
    while ((buffer.size() % kSha1BlockSize) != 56)
        buffer.push_back(0x00);
    for (int i = 7; i >= 0; i--)
        buffer.push_back(static_cast<unsigned char>((bit_length >> (i * 8)) & 0xFF));

    uint32_t h0 = 0x67452301;
    uint32_t h1 = 0xEFCDAB89;
    uint32_t h2 = 0x98BADCFE;
    uint32_t h3 = 0x10325476;
    uint32_t h4 = 0xC3D2E1F0;

    for (size_t offset = 0; offset < buffer.size(); offset += kSha1BlockSize)
    {
        uint32_t words[80] = {0};
        for (size_t i = 0; i < 16; i++)
        {
            size_t index = offset + i * 4;
            words[i] = (static_cast<uint32_t>(buffer[index]) << 24) |
                       (static_cast<uint32_t>(buffer[index + 1]) << 16) |
                       (static_cast<uint32_t>(buffer[index + 2]) << 8) |
                       static_cast<uint32_t>(buffer[index + 3]);
        }
        for (size_t i = 16; i < 80; i++)
            words[i] = LeftRotate(words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16], 1);

        uint32_t a = h0;
        uint32_t b = h1;
        uint32_t c = h2;
        uint32_t d = h3;
        uint32_t e = h4;

        for (size_t i = 0; i < 80; i++)
        {
            uint32_t f = 0;
            uint32_t k = 0;
            if (i < 20)
            {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999;
            }
            else if (i < 40)
            {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1;
            }
            else if (i < 60)
            {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDC;
            }
            else
            {
                f = b ^ c ^ d;
                k = 0xCA62C1D6;
            }

            uint32_t temp = LeftRotate(a, 5) + f + e + k + words[i];
            e = d;
            d = c;
            c = LeftRotate(b, 30);
            b = a;
            a = temp;
        }

        h0 += a;
        h1 += b;
        h2 += c;
        h3 += d;
        h4 += e;
    }

    array<unsigned char, kSha1Size> digest = {0};
    uint32_t state[] = {h0, h1, h2, h3, h4};
    for (size_t i = 0; i < 5; i++)
    {
        digest[i * 4] = static_cast<unsigned char>((state[i] >> 24) & 0xFF);
        digest[i * 4 + 1] = static_cast<unsigned char>((state[i] >> 16) & 0xFF);
        digest[i * 4 + 2] = static_cast<unsigned char>((state[i] >> 8) & 0xFF);
        digest[i * 4 + 3] = static_cast<unsigned char>(state[i] & 0xFF);
    }
    return digest;
}

bool HmacSha1(const vector<unsigned char> &key, const unsigned char *data1, ULONG data1_len,
              const unsigned char *data2, ULONG data2_len, unsigned char *output)
{
    if (output == NULL)
        return false;

    vector<unsigned char> normalized_key = key;
    if (normalized_key.size() > kSha1BlockSize)
    {
        array<unsigned char, kSha1Size> key_digest = Sha1Digest(normalized_key.data(), normalized_key.size());
        normalized_key.assign(key_digest.begin(), key_digest.end());
    }

    array<unsigned char, kSha1BlockSize> inner_pad = {0};
    array<unsigned char, kSha1BlockSize> outer_pad = {0};
    for (size_t i = 0; i < normalized_key.size(); i++)
    {
        inner_pad[i] = normalized_key[i];
        outer_pad[i] = normalized_key[i];
    }
    for (size_t i = 0; i < kSha1BlockSize; i++)
    {
        inner_pad[i] ^= 0x36;
        outer_pad[i] ^= 0x5C;
    }

    vector<unsigned char> inner_input;
    inner_input.reserve(kSha1BlockSize + data1_len + data2_len);
    inner_input.insert(inner_input.end(), inner_pad.begin(), inner_pad.end());
    if (data1 != NULL && data1_len > 0)
        inner_input.insert(inner_input.end(), data1, data1 + data1_len);
    if (data2 != NULL && data2_len > 0)
        inner_input.insert(inner_input.end(), data2, data2 + data2_len);
    array<unsigned char, kSha1Size> inner_digest = Sha1Digest(inner_input.data(), inner_input.size());

    vector<unsigned char> outer_input;
    outer_input.reserve(kSha1BlockSize + kSha1Size);
    outer_input.insert(outer_input.end(), outer_pad.begin(), outer_pad.end());
    outer_input.insert(outer_input.end(), inner_digest.begin(), inner_digest.end());
    array<unsigned char, kSha1Size> outer_digest = Sha1Digest(outer_input.data(), outer_input.size());
    memcpy(output, outer_digest.data(), kSha1Size);
    return true;
}

bool Pbkdf2Sha1(const vector<unsigned char> &password, const unsigned char *salt, ULONG salt_len,
                ULONGLONG iterations, unsigned char *output, ULONG output_len)
{
    if (iterations == 0 || output == NULL || output_len == 0 || salt == NULL)
        return false;

    uint32_t block_count = (output_len + kSha1Size - 1) / kSha1Size;
    size_t copied = 0;
    vector<unsigned char> salt_block(salt, salt + salt_len);
    salt_block.resize(salt_len + 4);

    for (uint32_t block_index = 1; block_index <= block_count; block_index++)
    {
        salt_block[salt_len] = static_cast<unsigned char>((block_index >> 24) & 0xFF);
        salt_block[salt_len + 1] = static_cast<unsigned char>((block_index >> 16) & 0xFF);
        salt_block[salt_len + 2] = static_cast<unsigned char>((block_index >> 8) & 0xFF);
        salt_block[salt_len + 3] = static_cast<unsigned char>(block_index & 0xFF);

        array<unsigned char, kSha1Size> u = {0};
        array<unsigned char, kSha1Size> block = {0};
        if (!HmacSha1(password, salt_block.data(), static_cast<ULONG>(salt_block.size()), NULL, 0, u.data()))
            return false;
        memcpy(block.data(), u.data(), kSha1Size);

        for (ULONGLONG iteration = 1; iteration < iterations; iteration++)
        {
            if (!HmacSha1(password, u.data(), static_cast<ULONG>(u.size()), NULL, 0, u.data()))
                return false;
            for (size_t i = 0; i < kSha1Size; i++)
                block[i] ^= u[i];
        }

        size_t remaining = output_len - copied;
        size_t to_copy = remaining < kSha1Size ? remaining : kSha1Size;
        memcpy(output + copied, block.data(), to_copy);
        copied += to_copy;
    }

    return true;
}

bool VerifyDbKey(const vector<unsigned char> &key, const wstring &db_path)
{
    if (key.size() != kKeySize)
        return false;

    FILE *fp = NULL;
    if (WfopenCompat(&fp, db_path.c_str(), L"rb") != 0 || fp == NULL)
        return false;

    vector<unsigned char> page(kPageSize);
    size_t read = fread(page.data(), 1, page.size(), fp);
    fclose(fp);
    if (read != page.size())
        return false;

    vector<unsigned char> salt(page.begin(), page.begin() + kSaltSize);
    vector<unsigned char> first_page(page.begin() + kSaltSize, page.end());
    vector<unsigned char> derived_key(kKeySize);
    if (!Pbkdf2Sha1(key, salt.data(), static_cast<ULONG>(salt.size()), kDefaultIter,
                    derived_key.data(), static_cast<ULONG>(derived_key.size())))
        return false;

    array<unsigned char, kSaltSize> mac_salt = {0};
    for (size_t i = 0; i < kSaltSize; i++)
        mac_salt[i] = salt[i] ^ 58;

    vector<unsigned char> mac_key(kKeySize);
    if (!Pbkdf2Sha1(derived_key, mac_salt.data(), static_cast<ULONG>(mac_salt.size()), 2,
                    mac_key.data(), static_cast<ULONG>(mac_key.size())))
        return false;

    array<unsigned char, kSha1Size> digest = {0};
    if (!HmacSha1(mac_key, first_page.data(), static_cast<ULONG>(first_page.size() - 32),
                  kMacTrailer, sizeof(kMacTrailer), digest.data()))
        return false;

    return memcmp(digest.data(), first_page.data() + first_page.size() - 32, kSha1Size) == 0;
}

void CollectPatternHits(const unsigned char *base, size_t image_size, const unsigned char *pattern,
                        size_t pattern_size, vector<uintptr_t> &hits)
{
    vector<uintptr_t> current_hits;
    for (size_t i = 0; i + pattern_size <= image_size; i++)
    {
        if (memcmp(base + i, pattern, pattern_size) == 0)
            current_hits.push_back(reinterpret_cast<uintptr_t>(base + i));
    }
    if (current_hits.size() >= 2)
        hits.insert(hits.end(), current_hits.begin(), current_hits.end());
}

bool SearchDbKeyHex(const wstring &micro_msg_path, string &key_hex)
{
    HMODULE module = GetModuleHandleA("WeChatWin.dll");
    if (module == NULL)
        return false;

    auto *dos_header = reinterpret_cast<PIMAGE_DOS_HEADER>(module);
    if (dos_header->e_magic != IMAGE_DOS_SIGNATURE)
        return false;
    auto *nt_headers = reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<unsigned char *>(module) + dos_header->e_lfanew);
    if (nt_headers->Signature != IMAGE_NT_SIGNATURE)
        return false;

    const unsigned char *image_base = reinterpret_cast<const unsigned char *>(module);
    size_t image_size = nt_headers->OptionalHeader.SizeOfImage;
    vector<uintptr_t> hits;
    CollectPatternHits(image_base, image_size, kPhoneTypeIphone, sizeof(kPhoneTypeIphone), hits);
    CollectPatternHits(image_base, image_size, kPhoneTypeAndroid, sizeof(kPhoneTypeAndroid), hits);
    CollectPatternHits(image_base, image_size, kPhoneTypeIpad, sizeof(kPhoneTypeIpad), hits);
    if (hits.empty())
        return false;

    std::sort(hits.begin(), hits.end());
    const size_t pointer_size = sizeof(uintptr_t);

    for (auto hit = hits.rbegin(); hit != hits.rend(); ++hit)
    {
        uintptr_t lower_bound = *hit > kSearchBackBytes ? *hit - kSearchBackBytes : reinterpret_cast<uintptr_t>(image_base);
        for (uintptr_t cursor = *hit;;)
        {
            uintptr_t key_address = 0;
            if (TryReadMemory(cursor, &key_address, pointer_size) && key_address != 0)
            {
                vector<unsigned char> key(kKeySize);
                if (TryReadMemory(key_address, key.data(), key.size()) && VerifyDbKey(key, micro_msg_path))
                {
                    key_hex = BytesToHex(key.data(), key.size());
                    return true;
                }
            }
            if (cursor < lower_bound + pointer_size)
                break;
            cursor -= pointer_size;
        }
    }

    return false;
}

bool ResolveMicroMsgPath(wstring &micro_msg_path, string &wxid_utf8)
{
    if (!IsWxLogin())
        return false;

    wstring wxid = GetSelfWxid();
    if (wxid.empty())
        return false;

    wxid_utf8 = UnicodeToUtf8(wxid.c_str());
    wstring wx_file_path = TrimTrailingSlash(NormalizePath(GetSelfFilePath()));
    vector<wstring> candidates;

    if (!wx_file_path.empty())
    {
        if (EndsWithPathComponent(wx_file_path, wxid))
            candidates.push_back(wx_file_path + L"\\Msg\\MicroMsg.db");
        candidates.push_back(wx_file_path + L"\\" + wxid + L"\\Msg\\MicroMsg.db");
        if (wx_file_path.find(L"WeChat Files") == wstring::npos)
            candidates.push_back(wx_file_path + L"\\WeChat Files\\" + wxid + L"\\Msg\\MicroMsg.db");
    }

    candidates.push_back(wstring(kDefaultWeChatFilesPath) + L"\\" + wxid + L"\\Msg\\MicroMsg.db");

    for (const auto &candidate : candidates)
    {
        if (FileExists(candidate))
        {
            micro_msg_path = candidate;
            return true;
        }
    }
    return false;
}

wstring GetDbKeyPath(const wstring &micro_msg_path)
{
    return ParentDirectory(micro_msg_path) + L"\\db_key.json";
}

bool LoadPersistedKey(const wstring &micro_msg_path, const wstring &db_key_path, string &key_hex)
{
    string content;
    if (!ReadFileText(db_key_path, content))
        return false;
    if (!ExtractJsonStringValue(content, "key", key_hex))
        return false;
    vector<unsigned char> key = HexToBytes(key_hex);
    return VerifyDbKey(key, micro_msg_path);
}

bool SavePersistedKey(const wstring &micro_msg_path, const wstring &db_key_path,
                      const string &wxid_utf8, const string &key_hex)
{
    string content;
    content += "{\n";
    content += "  \"wxid\": \"" + JsonEscape(wxid_utf8) + "\",\n";
    content += "  \"key\": \"" + JsonEscape(key_hex) + "\",\n";
    content += "  \"micro_msg_path\": \"" + JsonEscape(UnicodeToUtf8(micro_msg_path.c_str())) + "\",\n";
    content += "  \"source\": \"db_key_probe\"\n";
    content += "}\n";
    return WriteFileText(db_key_path, content);
}

EnsureState EnsureDbKeyDumped()
{
    ScopedExclusiveLock lock(&g_probe_lock);

    wstring micro_msg_path;
    string wxid_utf8;
    if (!ResolveMicroMsgPath(micro_msg_path, wxid_utf8))
        return EnsureState::kNotReady;

    wstring db_key_path = GetDbKeyPath(micro_msg_path);
    if (!g_cached_key_hex.empty() && g_cached_micro_msg_path == micro_msg_path)
        return EnsureState::kDone;

    string key_hex;
    if (LoadPersistedKey(micro_msg_path, db_key_path, key_hex))
    {
        g_cached_micro_msg_path = micro_msg_path;
        g_cached_key_hex = key_hex;
        return EnsureState::kDone;
    }

    if (!SearchDbKeyHex(micro_msg_path, key_hex))
        return EnsureState::kRetryableFailure;
    if (!SavePersistedKey(micro_msg_path, db_key_path, wxid_utf8, key_hex))
        return EnsureState::kRetryableFailure;

    g_cached_micro_msg_path = micro_msg_path;
    g_cached_key_hex = key_hex;
    DebugLog("persisted database key to " + UnicodeToUtf8(db_key_path.c_str()));
    return EnsureState::kDone;
}

DWORD WINAPI ProbeWorker(LPVOID)
{
    int search_failures = 0;
    while (true)
    {
        EnsureState state = EnsureDbKeyDumped();
        if (state == EnsureState::kDone)
            return 0;

        if (state == EnsureState::kRetryableFailure)
        {
            search_failures++;
            if (search_failures >= kMaxSearchFailures)
            {
                DebugLog("stopped after repeated search failures");
                return 0;
            }
        }
        else
        {
            search_failures = 0;
        }

        Sleep(kWorkerIntervalMs);
    }
}
} // namespace

extern "C" BOOL start_probe()
{
    if (InterlockedCompareExchange(&g_worker_started, 1, 0) != 0)
        return TRUE;

    HANDLE thread = CreateThread(NULL, 0, ProbeWorker, NULL, 0, NULL);
    if (thread == NULL)
    {
        InterlockedExchange(&g_worker_started, 0);
        return FALSE;
    }
    CloseHandle(thread);
    return TRUE;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hModule);
        start_probe();
    }
    return TRUE;
}
