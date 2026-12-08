#pragma once

#include "common/json.hpp"
#include <string>
#include <vector>

namespace tlsgen {

struct ProtocolCap {
    std::string name;
    int version_id = 0;
    bool supported_seclevel0 = false;
    bool supported_seclevel2 = false;
    int max_seclevel = -1;
    int min_seclevel = -1;
    int max_supported_seclevel = -1;
};

struct CipherCap {
    std::string name;
    std::string iana_name;
    std::string protocol;
    std::string kx;
    std::string auth;
    int bits = 0;
    int alg_bits = 0;
    int max_seclevel = 0;  // highest seclevel that permits this cipher (e.g., 0..5)
    int min_seclevel = 0;  // lowest seclevel value required if blocked at default 2 (0 if blocked at 2, or 0 if allowed everywhere; see required_seclevel)
    bool allowed_at_default = false;
};

struct GroupCap {
    std::string name;
    int nid = 0;
    bool supported_seclevel0 = false;
    bool supported_seclevel2 = false;
};

struct SigalgCap {
    std::string name;
    bool supported_seclevel0 = false;
    bool supported_seclevel2 = false;
};

struct TlsCapabilities {
    std::string openssl_version;
    int default_seclevel = 2;
    std::vector<ProtocolCap> protocols;
    std::vector<CipherCap> tls12_ciphers;
    std::vector<CipherCap> tls13_ciphersuites;
    std::vector<GroupCap> groups;
    std::vector<SigalgCap> sigalgs;

    JsonValue to_json() const;
};

TlsCapabilities discover_tls_capabilities();

} // namespace tlsgen
