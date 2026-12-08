#pragma once

#include <cerrno>
#include <cstring>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/sslerr.h>
#include <string>
#include <vector>

namespace tlsgen {

enum class ErrorCategory : size_t {
    TcpTimeout = 0,
    TcpRefused = 1,
    TcpReset = 2,
    SocketFd = 3,
    TlsAlert = 4,
    TlsVersionCipher = 5,
    CertVerify = 6,
    EofUnexpected = 7,
    Other = 8,
    Count = 9
};

inline const char* error_category_name(ErrorCategory cat) noexcept {
    switch (cat) {
        case ErrorCategory::TcpTimeout: return "tcp_timeout";
        case ErrorCategory::TcpRefused: return "tcp_refused";
        case ErrorCategory::TcpReset: return "tcp_reset";
        case ErrorCategory::SocketFd: return "socket_fd";
        case ErrorCategory::TlsAlert: return "tls_alert";
        case ErrorCategory::TlsVersionCipher: return "tls_version_cipher";
        case ErrorCategory::CertVerify: return "cert_verify";
        case ErrorCategory::EofUnexpected: return "eof_unexpected";
        case ErrorCategory::Other:
        default: return "other";
    }
}

inline std::string format_openssl_error(unsigned long err) {
    if (err == 0) return {};
    char buf[256]{};
    ERR_error_string_n(err, buf, sizeof(buf));
    return std::string(buf);
}

inline std::vector<std::string> drain_openssl_errors() {
    std::vector<std::string> out;
    unsigned long err = 0;
    while ((err = ERR_get_error()) != 0) {
        out.push_back(format_openssl_error(err));
    }
    return out;
}

inline std::string drain_openssl_errors_joined() {
    auto errs = drain_openssl_errors();
    std::string out;
    for (size_t i = 0; i < errs.size(); ++i) {
        if (i > 0) out += "; ";
        out += errs[i];
    }
    return out;
}

inline ErrorCategory classify_errno(int err_no) noexcept {
    switch (err_no) {
        case ETIMEDOUT:
            return ErrorCategory::TcpTimeout;
        case ECONNREFUSED:
        case EHOSTUNREACH:
        case ENETUNREACH:
            return ErrorCategory::TcpRefused;
        case ECONNRESET:
        case ECONNABORTED:
        case EPIPE:
            return ErrorCategory::TcpReset;
        case EMFILE:
        case ENFILE:
        case ENOBUFS:
        case ENOMEM:
        case EADDRNOTAVAIL:
        case EADDRINUSE:
            return ErrorCategory::SocketFd;
        default:
            return ErrorCategory::Other;
    }
}

inline ErrorCategory classify_openssl_error(unsigned long err, int ssl_err, int sys_errno) noexcept {
    if (ssl_err == SSL_ERROR_SYSCALL) {
        if (sys_errno != 0) {
            return classify_errno(sys_errno);
        }
        if (err == 0) {
            return ErrorCategory::EofUnexpected;
        }
    }
    if (ssl_err == SSL_ERROR_ZERO_RETURN) {
        return ErrorCategory::EofUnexpected;
    }

    int lib = ERR_GET_LIB(err);
    int reason = ERR_GET_REASON(err);

    if (lib == ERR_LIB_SSL) {
        switch (reason) {
            case SSL_R_CERTIFICATE_VERIFY_FAILED:
            case SSL_R_SSLV3_ALERT_BAD_CERTIFICATE:
            case SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED:
            case SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED:
            case SSL_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN:
            case SSL_R_SSLV3_ALERT_NO_CERTIFICATE:
            case SSL_R_SSLV3_ALERT_UNSUPPORTED_CERTIFICATE:
            case SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED:
            case SSL_R_TLSV1_ALERT_UNKNOWN_CA:
                return ErrorCategory::CertVerify;

            case SSL_R_UNSUPPORTED_PROTOCOL:
            case SSL_R_WRONG_VERSION_NUMBER:
            case SSL_R_NO_SHARED_CIPHER:
            case SSL_R_NO_SHARED_GROUPS:
            case SSL_R_NO_SUITABLE_SIGNATURE_ALGORITHM:
            case SSL_R_TLSV1_ALERT_PROTOCOL_VERSION:
            case SSL_R_TLSV1_ALERT_INSUFFICIENT_SECURITY:
            case SSL_R_TLSV1_ALERT_INAPPROPRIATE_FALLBACK:
            case SSL_R_NO_CIPHERS_AVAILABLE:
            case SSL_R_VERSION_TOO_LOW:
            case SSL_R_VERSION_TOO_HIGH:
                return ErrorCategory::TlsVersionCipher;

            case SSL_R_UNEXPECTED_EOF_WHILE_READING:
                return ErrorCategory::EofUnexpected;

            default:
                if (reason >= SSL_AD_REASON_OFFSET) {
                    return ErrorCategory::TlsAlert;
                }
                return ErrorCategory::Other;
        }
    }

    if (lib == ERR_LIB_X509 || lib == ERR_LIB_OCSP) {
        return ErrorCategory::CertVerify;
    }

    if (err == 0 && sys_errno != 0) {
        return classify_errno(sys_errno);
    }

    return ErrorCategory::Other;
}

} // namespace tlsgen
