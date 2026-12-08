#pragma once

#include "common/json.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace tlsgen {

enum class PkiKeyType {
    RSA2048,
    RSA4096,
    ECDSA_P256,
    ECDSA_P384,
    Ed25519
};

PkiKeyType parse_pki_key_type(const std::string& s);
std::string pki_key_type_to_string(PkiKeyType kt);

struct PkiRequest {
    PkiKeyType key_type = PkiKeyType::ECDSA_P256;
    std::vector<std::string> san_dns;
    std::vector<std::string> san_ips;
    bool generate_client_cert = true;
    bool generate_ocsp_response = true;
    int validity_days = 30;
};

struct PkiBundle {
    std::string key_type;
    std::string ca_pem;
    std::string server_cert_pem;
    std::string server_key_pem;
    std::string client_cert_pem;
    std::string client_key_pem;
    std::string ocsp_response_b64;

    JsonValue to_json() const;
};

PkiBundle generate_ephemeral_pki(const PkiRequest& req);
PkiRequest pki_request_from_config(const JsonValue& config);

std::vector<uint8_t> base64_decode(const std::string& b64);
std::string base64_encode(const uint8_t* data, size_t len);

} // namespace tlsgen
