// Copyright (c) 2024 All rights reserved
//
// The wizard's "check before Next" (issue #141). One immediate custom action, CheckWizardInputs, that the config
// page's Next button runs through DoAction. It looks at the two values update-secret verifies at install time and
// reports what it finds in JAS_CHECK_PROBLEM, which the dialog then shows with Back and Skip:
//   1. JENKINS_JAVA_PATH, when set, must hold java.exe (the folder that CONTAINS it, no JAVA_HOME fallback), as in
//      UpdateSecretVerifier.VerifyJavaPath.
//   2. The host and port of JENKINS_URL must answer a TCP connect, 5 s for the name lookup and 5 s per address, as
//      in TcpConnectivityChecker. Skipped when a proxy may carry the URL: JENKINS_PROXY set (the install checks the
//      route through it in WriteNetwork1), or, with JENKINS_PROXY empty, a system proxy - what the install's probe
//      then routes through (HttpClient.DefaultProxy: the proxy environment variables, else the Windows proxy
//      settings). A controller reached only through a proxy need not accept a direct connection, and skipping can
//      only miss a problem, never invent one; WriteConfig still checks.
//
// What this is NOT: a URL format check. The format rule lives in ControllerUrl, the page's condition rows stop the
// common mistakes before this runs, and WriteConfig stays the authority. A URL this code cannot take apart is left
// alone, so it can only ever block on a positive finding: a missing java.exe, a name that does not resolve, or no
// address that answers.
//
// Why native, and why that is safe here: the action is in NO sequence table, only behind a dialog ControlEvent, so
// it runs in the client's custom-action server during the UI and never in the execute transaction where the
// outgoing x64 product's custom actions would share a server with this package's ARM64 DLL (see the .wixproj note
// on the WiX Util extension). WixUIValidatePath, behind InstallDirDlg's Next, runs exactly the same way. The
// custom action is Return="ignore", so a DLL that fails to load or run leaves JAS_CHECK_PROBLEM empty and the
// wizard carries on to the install-time check, as before this existed.
//
// No value is a secret here: a URL and a folder. The URL's userinfo is never shown (only host and port are).

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00 // GetAddrInfoExCancel and the overlapped GetAddrInfoExW timeout need Windows 8+
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <urlmon.h>
#include <winhttp.h>

#include <initializer_list>
#include <string>
#include <vector>

namespace
{
constexpr DWORD TimeoutMs = 5000;
constexpr wchar_t ProblemProperty[] = L"JAS_CHECK_PROBLEM";

std::wstring GetProperty(MSIHANDLE session, const wchar_t* name)
{
    DWORD length = 0;
    wchar_t empty[1] = L"";
    UINT rc = MsiGetPropertyW(session, name, empty, &length);
    if (rc != ERROR_MORE_DATA && rc != ERROR_SUCCESS)
    {
        return {};
    }

    std::vector<wchar_t> buffer(static_cast<size_t>(length) + 1);
    length = static_cast<DWORD>(buffer.size());
    if (MsiGetPropertyW(session, name, buffer.data(), &length) != ERROR_SUCCESS)
    {
        return {};
    }

    return std::wstring(buffer.data(), length);
}

// A line in the MSI log (/l*v), so a verbose log says what the check found.
void Log(MSIHANDLE session, const std::wstring& text)
{
    PMSIHANDLE record = MsiCreateRecord(1);
    if (record == 0)
    {
        return;
    }

    std::wstring line = L"JasWizardCheck: " + text;
    MsiRecordSetStringW(record, 0, line.c_str());
    MsiProcessMessage(session, INSTALLMESSAGE_INFO, record);
}

bool IsBlank(const std::wstring& value)
{
    return value.find_first_not_of(L" \t\r\n") == std::wstring::npos;
}

bool FileExists(const std::wstring& path)
{
    DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

// Path.Combine's rule for a relative second part: one separator between the two, none added after one.
std::wstring Join(const std::wstring& folder, const wchar_t* name)
{
    if (folder.empty())
    {
        return name;
    }

    wchar_t last = folder.back();
    return (last == L'\\' || last == L'/' || last == L':') ? folder + name : folder + L"\\" + name;
}

// The system's own text for a Winsock or Win32 error, trimmed of its trailing line break.
std::wstring ErrorText(DWORD code)
{
    wchar_t* text = nullptr;
    DWORD length = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code,
        0, reinterpret_cast<wchar_t*>(&text), 0, nullptr);
    std::wstring result = length != 0 && text != nullptr ? std::wstring(text, length) : L"error " + std::to_wstring(code);
    if (text != nullptr)
    {
        LocalFree(text);
    }

    while (!result.empty() && (result.back() == L'\n' || result.back() == L'\r' || result.back() == L' ' || result.back() == L'.'))
    {
        result.pop_back();
    }

    return result;
}

// UpdateSecretOptions.SanitizePathArgument, so the page checks the folder the install will: surrounding white space
// and trailing quotes off, then one trailing separator unless that is the root's own.
std::wstring SanitizePath(const std::wstring& value)
{
    auto trim = [](std::wstring text) {
        size_t first = 0;
        while (first < text.size() && iswspace(text[first]))
        {
            ++first;
        }

        size_t last = text.size();
        while (last > first && iswspace(text[last - 1]))
        {
            --last;
        }

        return text.substr(first, last - first);
    };

    std::wstring path = trim(value);
    while (!path.empty() && path.back() == L'"')
    {
        path.pop_back();
    }

    path = trim(path);
    bool root = path.size() == 1 || (path.size() == 3 && path[1] == L':');
    if (!path.empty() && (path.back() == L'\\' || path.back() == L'/') && !root)
    {
        path.pop_back();
    }

    return path;
}

// Check 1. Empty when java.exe is there; else the reason, with the JDK-root hint the verifier gives.
std::wstring CheckJavaPath(const std::wstring& value)
{
    std::wstring javaPath = SanitizePath(value);
    if (javaPath.empty() || FileExists(Join(javaPath, L"java.exe")))
    {
        return {};
    }

    std::wstring bin = Join(javaPath, L"bin");
    std::wstring hint = FileExists(Join(bin, L"java.exe"))
        ? L" It is in '" + bin + L"': give that folder."
        : L" Give the folder that contains java.exe (a JDK's bin folder).";
    return L"Java Path: java.exe was not found in '" + javaPath + L"'." + hint;
}

struct Endpoint
{
    std::wstring Scheme;
    std::wstring Host;
    std::wstring Port;
};

// The host and port of the URL, or false when the URL cannot be taken apart that way, in which case the page lets
// it through and WriteConfig judges it. The page's conditions have already asked for a written port. An IPv6
// literal is connected to without its brackets, whichever way IUri hands it back.
bool ParseEndpoint(const std::wstring& url, Endpoint& endpoint)
{
    IUri* uri = nullptr;
    if (FAILED(CreateUri(url.c_str(), Uri_CREATE_CANONICALIZE, 0, &uri)) || uri == nullptr)
    {
        return false;
    }

    // S_OK only: both getters answer S_FALSE when the URL has no such part.
    bool ok = false;
    BSTR scheme = nullptr;
    BSTR host = nullptr;
    DWORD port = 0;
    if (uri->GetSchemeName(&scheme) == S_OK && scheme != nullptr
        && uri->GetHost(&host) == S_OK && host != nullptr && SysStringLen(host) != 0
        && uri->GetPort(&port) == S_OK && port != 0 && port <= 65535)
    {
        endpoint.Scheme.assign(scheme, SysStringLen(scheme));
        endpoint.Host.assign(host, SysStringLen(host));
        if (endpoint.Host.size() > 2 && endpoint.Host.front() == L'[' && endpoint.Host.back() == L']')
        {
            endpoint.Host = endpoint.Host.substr(1, endpoint.Host.size() - 2);
        }

        endpoint.Port = std::to_wstring(port);
        ok = true;
    }

    SysFreeString(scheme);
    SysFreeString(host);
    uri->Release();
    return ok;
}

// Resolves the host with its own time limit. GetAddrInfoExW honours a timeout only when called overlapped.
int Resolve(const Endpoint& endpoint, PADDRINFOEXW& result)
{
    ADDRINFOEXW hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    OVERLAPPED overlapped = {};
    overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (overlapped.hEvent == nullptr)
    {
        return static_cast<int>(GetLastError());
    }

    timeval timeout = {static_cast<long>(TimeoutMs / 1000), 0};
    HANDLE cancel = nullptr;
    int rc = GetAddrInfoExW(endpoint.Host.c_str(), endpoint.Port.c_str(), NS_ALL, nullptr, &hints, &result, &timeout,
                            &overlapped, nullptr, &cancel);
    if (rc == WSA_IO_PENDING)
    {
        // The call times itself out; the wait has a margin over that and cancels if the system did not.
        if (WaitForSingleObject(overlapped.hEvent, TimeoutMs + 1000) != WAIT_OBJECT_0)
        {
            GetAddrInfoExCancel(&cancel);
            WaitForSingleObject(overlapped.hEvent, INFINITE);
        }

        rc = GetAddrInfoExOverlappedResult(&overlapped);
    }

    CloseHandle(overlapped.hEvent);
    return rc;
}

// One address: 0 when it accepted the connection, WSAETIMEDOUT when it did not answer in time, else its error.
int Connect(const ADDRINFOEXW& address)
{
    SOCKET s = socket(address.ai_family, address.ai_socktype, address.ai_protocol);
    if (s == INVALID_SOCKET)
    {
        return WSAGetLastError();
    }

    u_long nonBlocking = 1;
    int rc = ioctlsocket(s, FIONBIO, &nonBlocking);
    if (rc == 0 && connect(s, address.ai_addr, static_cast<int>(address.ai_addrlen)) != 0)
    {
        rc = WSAGetLastError();
        if (rc == WSAEWOULDBLOCK)
        {
            fd_set writable;
            fd_set failed;
            FD_ZERO(&writable);
            FD_ZERO(&failed);
            FD_SET(s, &writable);
            FD_SET(s, &failed);
            timeval timeout = {static_cast<long>(TimeoutMs / 1000), 0};
            int ready = select(0, nullptr, &writable, &failed, &timeout);
            if (ready == 0)
            {
                rc = WSAETIMEDOUT;
            }
            else if (ready == SOCKET_ERROR)
            {
                rc = WSAGetLastError();
            }
            else if (FD_ISSET(s, &failed))
            {
                int error = 0;
                int size = sizeof(error);
                rc = getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &size) == 0 && error != 0
                    ? error
                    : WSAECONNREFUSED;
            }
            else
            {
                rc = 0;
            }
        }
    }
    else if (rc != 0)
    {
        rc = WSAGetLastError();
    }

    closesocket(s);
    return rc;
}

bool IsSet(const wchar_t* text)
{
    return text != nullptr && !IsBlank(text);
}

void FreeAll(std::initializer_list<LPWSTR> texts)
{
    for (LPWSTR text : texts)
    {
        if (text != nullptr)
        {
            GlobalFree(text);
        }
    }
}

// Why a proxy may carry the URL when JENKINS_PROXY is empty, or empty when the route is direct. It mirrors
// HttpClient.DefaultProxy on Windows, which the install's probe uses for that case: the proxy environment variables
// first, then the user's Windows proxy settings (else the WinHTTP machine setting). It decides "may" without the
// bypass and NO_PROXY rules: a URL wrongly taken as proxied is only left to the install, never reported.
std::wstring SystemProxy(const Endpoint& endpoint)
{
    for (const wchar_t* name : {L"HTTP_PROXY", L"HTTPS_PROXY", L"ALL_PROXY"})
    {
        // Non-zero for any non-empty value: a longer one returns the size it needs. Names are case-insensitive.
        wchar_t value[2] = {};
        if (GetEnvironmentVariableW(name, value, 2) != 0)
        {
            return std::wstring(L"the environment variable ") + name + L" is set";
        }
    }

    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG user = {};
    if (!WinHttpGetIEProxyConfigForCurrentUser(&user))
    {
        WINHTTP_PROXY_INFO machine = {};
        bool named = WinHttpGetDefaultProxyConfiguration(&machine)
            && machine.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && IsSet(machine.lpszProxy);
        FreeAll({machine.lpszProxy, machine.lpszProxyBypass});
        return named ? L"a WinHTTP proxy is configured" : L"";
    }

    std::wstring reason;
    if (IsSet(user.lpszProxy))
    {
        reason = L"a Windows proxy server is configured";
    }
    else if (IsSet(user.lpszAutoConfigUrl))
    {
        reason = L"a Windows proxy setup script is configured";
    }
    else if (user.fAutoDetect)
    {
        // Ask auto-detection (WPAD) itself: it is on by default and usually finds nothing, which is a direct route.
        HINTERNET session = WinHttpOpen(L"JasWizardCheck", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
                                        WINHTTP_NO_PROXY_BYPASS, 0);
        if (session != nullptr)
        {
            const int limit = static_cast<int>(TimeoutMs);
            WinHttpSetTimeouts(session, limit, limit, limit, limit);
            WINHTTP_AUTOPROXY_OPTIONS options = {};
            options.dwFlags = WINHTTP_AUTOPROXY_AUTO_DETECT;
            options.dwAutoDetectFlags = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
            options.fAutoLogonIfChallenged = TRUE;
            bool v6 = endpoint.Host.find(L':') != std::wstring::npos;
            std::wstring url = endpoint.Scheme + L"://" + (v6 ? L"[" + endpoint.Host + L"]" : endpoint.Host) + L":"
                + endpoint.Port + L"/";
            WINHTTP_PROXY_INFO found = {};
            if (WinHttpGetProxyForUrl(session, url.c_str(), &options, &found)
                && found.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && IsSet(found.lpszProxy))
            {
                reason = L"automatic proxy detection found a proxy";
            }

            FreeAll({found.lpszProxy, found.lpszProxyBypass});
            WinHttpCloseHandle(session);
        }
    }

    FreeAll({user.lpszAutoConfigUrl, user.lpszProxy, user.lpszProxyBypass});
    return reason;
}

// Check 2. Empty when an address answers, or when the URL cannot be taken apart; else the reason.
std::wstring CheckReachable(MSIHANDLE session, const std::wstring& url)
{
    Endpoint endpoint;
    if (IsBlank(url) || !ParseEndpoint(url, endpoint))
    {
        Log(session, L"the URL was not checked for reachability (no host and port to connect to); the install checks it");
        return {};
    }

    std::wstring proxy = SystemProxy(endpoint);
    if (!proxy.empty())
    {
        Log(session, proxy + L" and may carry the URL; the install checks the controller through it");
        return {};
    }

    std::wstring where = L"'" + endpoint.Host + L"' on port " + endpoint.Port;
    WSADATA wsa = {};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
    {
        Log(session, L"Winsock could not start; the URL was not checked for reachability");
        return {};
    }

    std::wstring problem;
    PADDRINFOEXW addresses = nullptr;
    int rc = Resolve(endpoint, addresses);
    if (rc != 0)
    {
        problem = rc == WSAETIMEDOUT || rc == WSA_E_CANCELLED
            ? L"the name lookup timed out after 5 seconds"
            : L"the name could not be resolved (" + ErrorText(static_cast<DWORD>(rc)) + L")";
    }
    else
    {
        int refused = 0;
        bool any = false;
        bool answered = false;
        for (PADDRINFOEXW a = addresses; a != nullptr && !answered; a = a->ai_next)
        {
            any = true;
            int result = Connect(*a);
            if (result == 0)
            {
                answered = true;
            }
            else if (result != WSAETIMEDOUT)
            {
                refused = result;
            }
        }

        if (!any)
        {
            problem = L"the name has no address";
        }
        else if (!answered)
        {
            problem = refused != 0 ? ErrorText(static_cast<DWORD>(refused)) : L"timed out after 5 seconds";
        }
    }

    if (addresses != nullptr)
    {
        FreeAddrInfoExW(addresses);
    }

    WSACleanup();
    if (problem.empty())
    {
        Log(session, L"Jenkins answered at " + where);
        return {};
    }

    return L"Jenkins URL: cannot reach Jenkins at " + where + L": " + problem + L".";
}
} // namespace

extern "C" UINT __stdcall CheckWizardInputs(MSIHANDLE session)
{
    std::wstring problems = CheckJavaPath(GetProperty(session, L"JENKINS_JAVA_PATH"));

    if (IsBlank(GetProperty(session, L"JENKINS_PROXY")))
    {
        std::wstring unreachable = CheckReachable(session, GetProperty(session, L"JENKINS_URL"));
        if (!unreachable.empty())
        {
            problems += (problems.empty() ? L"" : L"\r\n\r\n") + unreachable;
        }
    }
    else
    {
        Log(session, L"JENKINS_PROXY is set; the install checks the controller through the proxy");
    }

    Log(session, problems.empty() ? std::wstring(L"no problem found") : problems);
    MsiSetPropertyW(session, ProblemProperty, problems.c_str());
    return ERROR_SUCCESS;
}
