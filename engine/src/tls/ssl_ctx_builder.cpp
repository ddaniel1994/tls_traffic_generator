#include "tls/ssl_ctx_builder.hpp"
#include "tls/error_classify.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <openssl/bio.h>
#include <openssl/conf.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <sstream>

namespace tlsgen {

namespace {

int get_ctx_ex_index() {
    static int idx = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return idx;
}

std::string to_lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

void replace_all(std::string& s, const std::string& from, const std::string& to) {
    if (from.empty()) return;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
}

std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
    std::vector<uint8_t> out;
    std::string clean;
    for (char c : hex) {
        if (std::isxdigit(static_cast<unsigned char>(c))) clean.push_back(c);
    }
    if (clean.size() % 2 != 0) return {};
    out.reserve(clean.size() / 2);
    for (size_t i = 0; i < clean.size(); i += 2) {
        unsigned int byte = 0;
        std::istringstream iss(clean.substr(i, 2));
        iss >> std::hex >> byte;
        out.push_back(static_cast<uint8_t>(byte));
    }
    return out;
}

TicketKeyMaterial derive_ticket_key(const std::string& seed_hex) {
    std::vector<uint8_t> seed = hex_to_bytes(seed_hex);
    if (seed.empty()) {
        seed.resize(32);
        RAND_bytes(seed.data(), static_cast<int>(seed.size()));
    }
    TicketKeyMaterial km;
    // Expand seed deterministically using SHA-512 + SHA-256 -> 80 bytes
    uint8_t digest64[SHA512_DIGEST_LENGTH]{};
    SHA512(seed.data(), seed.size(), digest64);
    std::memcpy(km.key_name.data(), digest64, 16);
    std::memcpy(km.aes_key.data(), digest64 + 16, 32);

    std::vector<uint8_t> second_in = seed;
    second_in.insert(second_in.end(), digest64, digest64 + sizeof(digest64));
    uint8_t digest32[SHA256_DIGEST_LENGTH]{};
    SHA256(second_in.data(), second_in.size(), digest32);
    std::memcpy(km.hmac_key.data(), digest32, 32);
    return km;
}

ResumptionMode parse_resumption_mode(const std::string& s) {
    std::string l = to_lower_copy(s);
    if (l == "session_id" || l == "sessionid") return ResumptionMode::SessionId;
    if (l == "tickets" || l == "ticket") return ResumptionMode::Tickets;
    if (l == "both") return ResumptionMode::Both;
    return ResumptionMode::None;
}

MtlsVerifyMode parse_mtls_mode(const std::string& s) {
    std::string l = to_lower_copy(s);
    if (l == "optional" || l == "peer") return MtlsVerifyMode::Optional;
    if (l == "required" || l == "require") return MtlsVerifyMode::Required;
    return MtlsVerifyMode::None;
}

SniMode parse_sni_mode(const std::string& s) {
    std::string l = to_lower_copy(s);
    if (l == "fixed") return SniMode::Fixed;
    if (l == "templated") return SniMode::Templated;
    if (l == "list") return SniMode::List;
    return SniMode::None;
}

void apply_tls_json_layer(const JsonValue& obj, TlsSideConfig& dst) {
    if (!obj.is_object()) return;

    if (obj.contains("seclevel") && obj.get("seclevel").is_number())
        dst.seclevel = static_cast<int>(obj.get("seclevel").as_int(dst.seclevel));
    if (obj.contains("min_version") && obj.get("min_version").is_string())
        dst.min_version = obj.get("min_version").as_string();
    if (obj.contains("max_version") && obj.get("max_version").is_string())
        dst.max_version = obj.get("max_version").as_string();
    if (obj.contains("cipher_list") && obj.get("cipher_list").is_string())
        dst.cipher_list = obj.get("cipher_list").as_string();
    if (obj.contains("ciphersuites") && obj.get("ciphersuites").is_string())
        dst.ciphersuites = obj.get("ciphersuites").as_string();
    if (obj.contains("groups") && obj.get("groups").is_string())
        dst.groups = obj.get("groups").as_string();
    if (obj.contains("sigalgs") && obj.get("sigalgs").is_string())
        dst.sigalgs = obj.get("sigalgs").as_string();
    if (obj.contains("client_sigalgs") && obj.get("client_sigalgs").is_string())
        dst.client_sigalgs = obj.get("client_sigalgs").as_string();
    if (obj.contains("server_cipher_preference") && obj.get("server_cipher_preference").is_bool())
        dst.server_cipher_preference = obj.get("server_cipher_preference").as_bool();

    if (obj.contains("alpn") && obj.get("alpn").is_array()) {
        dst.alpn.clear();
        for (const auto& item : obj.get("alpn").as_array()) {
            if (item.is_string() && !item.as_string().empty()) {
                dst.alpn.push_back(item.as_string());
            }
        }
    }
    if (obj.contains("alpn_enforce") && obj.get("alpn_enforce").is_bool())
        dst.alpn_enforce = obj.get("alpn_enforce").as_bool();

    if (obj.contains("resumption") && obj.get("resumption").is_object()) {
        const auto& r = obj.get("resumption");
        if (r.contains("mode") && r.get("mode").is_string())
            dst.resumption.mode = parse_resumption_mode(r.get("mode").as_string());
        if (r.contains("reuse_count") && r.get("reuse_count").is_number())
            dst.resumption.reuse_count = r.get("reuse_count").as_uint();
        if (r.contains("ticket_lifetime_sec") && r.get("ticket_lifetime_sec").is_number())
            dst.resumption.ticket_lifetime_sec = r.get("ticket_lifetime_sec").as_uint(300);
        if (r.contains("num_tickets") && r.get("num_tickets").is_number())
            dst.resumption.num_tickets = static_cast<int>(r.get("num_tickets").as_int(2));
        if (r.contains("ticket_seed_hex") && r.get("ticket_seed_hex").is_string())
            dst.resumption.ticket_seed_hex = r.get("ticket_seed_hex").as_string();
    }

    if (obj.contains("mtls_verify") && obj.get("mtls_verify").is_string())
        dst.mtls_verify = parse_mtls_mode(obj.get("mtls_verify").as_string());
    if (obj.contains("verify_hostname") && obj.get("verify_hostname").is_bool())
        dst.verify_hostname = obj.get("verify_hostname").as_bool();
    if (obj.contains("verify_depth") && obj.get("verify_depth").is_number())
        dst.verify_depth = static_cast<int>(obj.get("verify_depth").as_int(4));

    if (obj.contains("ocsp_stapling") && obj.get("ocsp_stapling").is_object()) {
        const auto& o = obj.get("ocsp_stapling");
        if (o.contains("server_staple") && o.get("server_staple").is_bool())
            dst.ocsp_stapling.server_staple = o.get("server_staple").as_bool();
        if (o.contains("client_require") && o.get("client_require").is_bool())
            dst.ocsp_stapling.client_require = o.get("client_require").as_bool();
    }

    if (obj.contains("extended_master_secret") && obj.get("extended_master_secret").is_bool())
        dst.extended_master_secret = obj.get("extended_master_secret").as_bool();
    if (obj.contains("encrypt_then_mac") && obj.get("encrypt_then_mac").is_bool())
        dst.encrypt_then_mac = obj.get("encrypt_then_mac").as_bool();
    if (obj.contains("middlebox_compat") && obj.get("middlebox_compat").is_bool())
        dst.middlebox_compat = obj.get("middlebox_compat").as_bool();
    if (obj.contains("allow_renegotiation") && obj.get("allow_renegotiation").is_bool())
        dst.allow_renegotiation = obj.get("allow_renegotiation").as_bool();
    if (obj.contains("key_update_bytes") && obj.get("key_update_bytes").is_number())
        dst.key_update_bytes = obj.get("key_update_bytes").as_uint();
    if (obj.contains("early_data") && obj.get("early_data").is_bool())
        dst.early_data = obj.get("early_data").as_bool();
    if (obj.contains("max_send_fragment") && obj.get("max_send_fragment").is_number())
        dst.max_send_fragment = static_cast<uint32_t>(obj.get("max_send_fragment").as_uint(16384));

    if (obj.contains("ssl_conf_cmds")) {
        const auto& cmds = obj.get("ssl_conf_cmds");
        if (cmds.is_array()) {
            dst.ssl_conf_cmds.clear();
            for (const auto& item : cmds.as_array()) {
                if (item.is_object()) {
                    std::string c = item.get("cmd").as_string_or(item.get("name").as_string_or(""));
                    std::string v = item.get("value").as_string_or("");
                    if (!c.empty()) dst.ssl_conf_cmds.emplace_back(c, v);
                } else if (item.is_array() && item.as_array().size() >= 2) {
                    dst.ssl_conf_cmds.emplace_back(item.as_array()[0].as_string(), item.as_array()[1].as_string());
                }
            }
        } else if (cmds.is_object()) {
            dst.ssl_conf_cmds.clear();
            for (const auto& [k, v] : cmds.as_object()) {
                dst.ssl_conf_cmds.emplace_back(k, v.as_string());
            }
        }
    }
}

std::vector<uint8_t> build_alpn_wire(const std::vector<std::string>& protos) {
    std::vector<uint8_t> out;
    for (const auto& p : protos) {
        if (p.empty() || p.size() > 255) continue;
        out.push_back(static_cast<uint8_t>(p.size()));
        out.insert(out.end(), p.begin(), p.end());
    }
    return out;
}

int alpn_select_cb(SSL* ssl,
                   const unsigned char** out,
                   unsigned char* outlen,
                   const unsigned char* in,
                   unsigned int inlen,
                   void* arg) {
    auto* rt = static_cast<SslCtxRuntimeData*>(arg);
    (void)ssl;
    if (!rt || rt->alpn_wire.empty()) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    unsigned char* selected = nullptr;
    unsigned char selected_len = 0;
    int r = SSL_select_next_proto(&selected, &selected_len,
                                  rt->alpn_wire.data(), static_cast<unsigned int>(rt->alpn_wire.size()),
                                  in, inlen);
    if (r == OPENSSL_NPN_NEGOTIATED) {
        *out = selected;
        *outlen = selected_len;
        return SSL_TLSEXT_ERR_OK;
    }
    return rt->alpn_enforce ? SSL_TLSEXT_ERR_ALERT_FATAL : SSL_TLSEXT_ERR_NOACK;
}

int server_sni_cb(SSL* ssl, int* ad, void* arg) {
    (void)ssl;
    (void)ad;
    (void)arg;
    return SSL_TLSEXT_ERR_OK;
}

int ticket_key_evp_cb(SSL* s,
                      unsigned char key_name[16],
                      unsigned char* iv,
                      EVP_CIPHER_CTX* ctx,
                      EVP_MAC_CTX* hctx,
                      int enc) {
    SSL_CTX* sctx = SSL_get_SSL_CTX(s);
    auto* rt = static_cast<SslCtxRuntimeData*>(SSL_CTX_get_ex_data(sctx, get_ctx_ex_index()));
    if (!rt || !rt->has_ticket_key) return -1;

    const auto& km = rt->ticket_key;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, const_cast<char*>("SHA256"), 0),
        OSSL_PARAM_construct_end()
    };

    if (enc) {
        std::memcpy(key_name, km.key_name.data(), 16);
        if (RAND_bytes(iv, EVP_MAX_IV_LENGTH) <= 0) return -1;
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, km.aes_key.data(), iv) != 1) return -1;
        if (EVP_MAC_init(hctx, km.hmac_key.data(), km.hmac_key.size(), params) != 1) return -1;
        return 1;
    } else {
        if (std::memcmp(key_name, km.key_name.data(), 16) != 0) {
            return 0;
        }
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, km.aes_key.data(), iv) != 1) return -1;
        if (EVP_MAC_init(hctx, km.hmac_key.data(), km.hmac_key.size(), params) != 1) return -1;
        // Return 2 for TLS 1.3 so OpenSSL issues a replacement single-use PSK NewSessionTicket
        return (SSL_version(s) == TLS1_3_VERSION) ? 2 : 1;
    }
}

int server_ocsp_status_cb(SSL* s, void* arg) {
    auto* rt = static_cast<SslCtxRuntimeData*>(arg);
    if (!rt || rt->ocsp_der.empty()) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    unsigned char* copy = static_cast<unsigned char*>(OPENSSL_malloc(rt->ocsp_der.size()));
    if (!copy) return SSL_TLSEXT_ERR_ALERT_FATAL;
    std::memcpy(copy, rt->ocsp_der.data(), rt->ocsp_der.size());
    if (SSL_set_tlsext_status_ocsp_resp(s, copy, static_cast<long>(rt->ocsp_der.size())) != 1) {
        OPENSSL_free(copy);
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return SSL_TLSEXT_ERR_OK;
}

int client_ocsp_status_cb(SSL* s, void* arg) {
    auto* rt = static_cast<SslCtxRuntimeData*>(arg);
    const unsigned char* resp_bytes = nullptr;
    long resp_len = SSL_get_tlsext_status_ocsp_resp(s, &resp_bytes);
    if (!resp_bytes || resp_len <= 0) {
        return (rt && rt->ocsp_client_require) ? 0 : 1;
    }

    const unsigned char* p = resp_bytes;
    OCSP_RESPONSE* resp = d2i_OCSP_RESPONSE(nullptr, &p, resp_len);
    if (!resp) {
        return 0;
    }
    int status = OCSP_response_status(resp);
    if (status != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
        OCSP_RESPONSE_free(resp);
        return 0;
    }
    OCSP_BASICRESP* basic = OCSP_response_get1_basic(resp);
    OCSP_RESPONSE_free(resp);
    if (!basic) {
        return 0;
    }

    SSL_CTX* ctx = SSL_get_SSL_CTX(s);
    X509_STORE* store = SSL_CTX_get_cert_store(ctx);
    STACK_OF(X509)* chain = SSL_get_peer_cert_chain(s);
    int verify_ok = OCSP_basic_verify(basic, chain, store, 0);

    bool cert_good = false;
    if (verify_ok == 1) {
        X509* peer = SSL_get0_peer_certificate(s);
        // Find issuer in chain or store
        X509* issuer = nullptr;
        if (chain) {
            for (int i = 0; i < sk_X509_num(chain); ++i) {
                X509* candidate = sk_X509_value(chain, i);
                if (peer && X509_check_issued(candidate, peer) == X509_V_OK) {
                    issuer = candidate;
                    break;
                }
            }
        }
        if (!issuer && peer && store) {
            X509_STORE_CTX* sctx = X509_STORE_CTX_new();
            if (sctx && X509_STORE_CTX_init(sctx, store, peer, chain) == 1) {
                X509* found = nullptr;
                if (X509_STORE_CTX_get1_issuer(&found, sctx, peer) == 1 && found) {
                    issuer = found;
                    // Check status using issuer, then free found
                    OCSP_CERTID* cid = OCSP_cert_to_id(EVP_sha1(), peer, issuer);
                    if (cid) {
                        int cstat = 0, reason = 0;
                        ASN1_GENERALIZEDTIME *rev = nullptr, *thisupd = nullptr, *nextupd = nullptr;
                        if (OCSP_resp_find_status(basic, cid, &cstat, &reason, &rev, &thisupd, &nextupd) == 1) {
                            if (cstat == V_OCSP_CERTSTATUS_GOOD && OCSP_check_validity(thisupd, nextupd, 300, -1) == 1) {
                                cert_good = true;
                            }
                        }
                        OCSP_CERTID_free(cid);
                    }
                    X509_free(found);
                    X509_STORE_CTX_free(sctx);
                    OCSP_BASICRESP_free(basic);
                    return cert_good ? 1 : 0;
                }
                if (found) X509_free(found);
            }
            if (sctx) X509_STORE_CTX_free(sctx);
        }
        if (peer && issuer) {
            OCSP_CERTID* cid = OCSP_cert_to_id(EVP_sha1(), peer, issuer);
            if (cid) {
                int cstat = 0, reason = 0;
                ASN1_GENERALIZEDTIME *rev = nullptr, *thisupd = nullptr, *nextupd = nullptr;
                if (OCSP_resp_find_status(basic, cid, &cstat, &reason, &rev, &thisupd, &nextupd) == 1) {
                    if (cstat == V_OCSP_CERTSTATUS_GOOD && OCSP_check_validity(thisupd, nextupd, 300, -1) == 1) {
                        cert_good = true;
                    }
                }
                OCSP_CERTID_free(cid);
            }
        } else if (verify_ok == 1) {
            // If we cannot locate issuer locally but basic signature verified, check first response status
            if (OCSP_resp_count(basic) > 0) {
                OCSP_SINGLERESP* single = OCSP_resp_get0(basic, 0);
                ASN1_GENERALIZEDTIME *rev = nullptr, *thisupd = nullptr, *nextupd = nullptr;
                int reason = 0;
                if (OCSP_single_get0_status(single, &reason, &rev, &thisupd, &nextupd) == V_OCSP_CERTSTATUS_GOOD) {
                    if (OCSP_check_validity(thisupd, nextupd, 300, -1) == 1) {
                        cert_good = true;
                    }
                }
            }
        }
    }

    OCSP_BASICRESP_free(basic);
    return (verify_ok == 1 && cert_good) ? 1 : 0;
}

bool load_ca_bundle(SSL_CTX* ctx, const std::string& ca_pem, bool add_client_ca, std::vector<std::string>& errors) {
    if (ca_pem.empty()) return true;
    std::unique_ptr<BIO, decltype(&BIO_free_all)> bio(
        BIO_new_mem_buf(ca_pem.data(), static_cast<int>(ca_pem.size())), &BIO_free_all);
    if (!bio) {
        errors.push_back("Failed to allocate BIO for CA PEM");
        return false;
    }
    X509_STORE* store = SSL_CTX_get_cert_store(ctx);
    int loaded = 0;
    while (true) {
        X509* cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
        if (!cert) break;
        if (X509_STORE_add_cert(store, cert) != 1) {
            unsigned long err = ERR_peek_last_error();
            if (ERR_GET_REASON(err) != X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                errors.push_back("X509_STORE_add_cert failed: " + drain_openssl_errors_joined());
                X509_free(cert);
                return false;
            }
            ERR_clear_error();
        }
        if (add_client_ca) {
            SSL_CTX_add_client_CA(ctx, cert);
        }
        X509_free(cert);
        ++loaded;
    }
    ERR_clear_error();
    if (loaded == 0) {
        errors.push_back("Invalid CA PEM: no certificates parsed");
        return false;
    }
    return true;
}

bool load_cert_and_key(SSL_CTX* ctx,
                       const std::string& cert_pem,
                       const std::string& key_pem,
                       const char* label,
                       std::vector<std::string>& errors) {
    if (cert_pem.empty() && key_pem.empty()) return true;
    if (cert_pem.empty() || key_pem.empty()) {
        errors.push_back(std::string(label) + " cert and key must both be provided");
        return false;
    }

    {
        std::unique_ptr<BIO, decltype(&BIO_free_all)> cbio(
            BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size())), &BIO_free_all);
        if (!cbio) {
            errors.push_back(std::string(label) + " cert BIO alloc failed");
            return false;
        }
        std::unique_ptr<X509, decltype(&X509_free)> leaf(
            PEM_read_bio_X509_AUX(cbio.get(), nullptr, nullptr, nullptr), &X509_free);
        if (!leaf) {
            errors.push_back(std::string("Failed to parse ") + label + " certificate PEM: " + drain_openssl_errors_joined());
            return false;
        }
        if (SSL_CTX_use_certificate(ctx, leaf.get()) != 1) {
            errors.push_back(std::string("SSL_CTX_use_certificate(") + label + ") failed: " + drain_openssl_errors_joined());
            return false;
        }
        while (X509* extra = PEM_read_bio_X509(cbio.get(), nullptr, nullptr, nullptr)) {
            if (SSL_CTX_add_extra_chain_cert(ctx, extra) != 1) {
                X509_free(extra);
                errors.push_back(std::string("SSL_CTX_add_extra_chain_cert(") + label + ") failed: " + drain_openssl_errors_joined());
                return false;
            }
            // SSL_CTX_add_extra_chain_cert takes ownership of extra on success
        }
        ERR_clear_error();
    }

    {
        std::unique_ptr<BIO, decltype(&BIO_free_all)> kbio(
            BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size())), &BIO_free_all);
        if (!kbio) {
            errors.push_back(std::string(label) + " key BIO alloc failed");
            return false;
        }
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(
            PEM_read_bio_PrivateKey(kbio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
        if (!pkey) {
            errors.push_back(std::string("Failed to parse ") + label + " private key PEM: " + drain_openssl_errors_joined());
            return false;
        }
        if (SSL_CTX_use_PrivateKey(ctx, pkey.get()) != 1) {
            errors.push_back(std::string("SSL_CTX_use_PrivateKey(") + label + ") failed: " + drain_openssl_errors_joined());
            return false;
        }
    }

    if (SSL_CTX_check_private_key(ctx) != 1) {
        errors.push_back(std::string(label) + " certificate and private key mismatch: " + drain_openssl_errors_joined());
        return false;
    }
    return true;
}

} // namespace

std::string SniConfig::resolve_for_tuple(uint32_t client_ip, uint32_t server_ip, uint16_t server_port, uint64_t idx) const {
    switch (mode) {
        case SniMode::None:
            return {};
        case SniMode::Fixed:
            return value;
        case SniMode::Templated: {
            std::string s = value;
            replace_all(s, "{ip}", format_ipv4(server_ip));
            replace_all(s, "{server_ip}", format_ipv4(server_ip));
            replace_all(s, "{client_ip}", format_ipv4(client_ip));
            replace_all(s, "{port}", std::to_string(server_port));
            replace_all(s, "{idx}", std::to_string(idx));
            return s;
        }
        case SniMode::List:
            if (list.empty()) return value;
            return list[static_cast<size_t>(idx % list.size())];
    }
    return {};
}

int parse_tls_version(const std::string& s) {
    std::string l = to_lower_copy(s);
    if (l == "tlsv1" || l == "tlsv1.0" || l == "tls1.0" || l == "tls 1.0" || l == "1.0") return TLS1_VERSION;
    if (l == "tlsv1.1" || l == "tls1.1" || l == "tls 1.1" || l == "1.1") return TLS1_1_VERSION;
    if (l == "tlsv1.2" || l == "tls1.2" || l == "tls 1.2" || l == "1.2") return TLS1_2_VERSION;
    if (l == "tlsv1.3" || l == "tls1.3" || l == "tls 1.3" || l == "1.3") return TLS1_3_VERSION;
    return -1;
}

std::string tls_version_to_string(int ver) {
    switch (ver) {
        case TLS1_VERSION: return "TLSv1";
        case TLS1_1_VERSION: return "TLSv1.1";
        case TLS1_2_VERSION: return "TLSv1.2";
        case TLS1_3_VERSION: return "TLSv1.3";
        default: return "Unknown";
    }
}

RunConfig RunConfig::from_json(const JsonValue& root) {
    RunConfig cfg;
    cfg.name = root.get("name").as_string_or("");
    cfg.allow_mismatch_negative_test = root.get("allow_mismatch_negative_test").as_bool(false);

    // Network
    const auto& net = root.get("network");
    if (net.is_object()) {
        cfg.network.client_interface = net.get("client_interface").as_string_or(cfg.network.client_interface);
        cfg.network.server_interface = net.get("server_interface").as_string_or(cfg.network.server_interface);
        cfg.network.client_cidr = net.get("client_cidr").as_string_or(cfg.network.client_cidr);
        cfg.network.server_cidr = net.get("server_cidr").as_string_or(cfg.network.server_cidr);
        if (net.contains("server_ports") && net.get("server_ports").is_array()) {
            cfg.network.server_ports.clear();
            for (const auto& p : net.get("server_ports").as_array()) {
                int port = static_cast<int>(p.as_int(0));
                if (port > 0 && port <= 65535) {
                    uint16_t uport = static_cast<uint16_t>(port);
                    if (std::find(cfg.network.server_ports.begin(), cfg.network.server_ports.end(), uport) ==
                        cfg.network.server_ports.end()) {
                        cfg.network.server_ports.push_back(uport);
                    }
                }
            }
        }
        std::string dist = to_lower_copy(net.get("tuple_distribution").as_string_or("round_robin"));
        cfg.network.tuple_distribution = (dist == "random") ? TupleDistMode::Random : TupleDistMode::RoundRobin;
        cfg.network.strip_host_edges = net.get("strip_host_edges").as_bool(false);
    }

    // Load
    const auto& ld = root.get("load");
    if (ld.is_object()) {
        std::string m = to_lower_copy(ld.get("mode").as_string_or("cps"));
        if (m == "bulk") cfg.load.mode = LoadMode::Bulk;
        else if (m == "keepalive" || m == "keep_alive") cfg.load.mode = LoadMode::KeepAlive;
        else cfg.load.mode = LoadMode::Cps;

        cfg.load.worker_threads = std::max(1, static_cast<int>(ld.get("worker_threads").as_int(cfg.load.worker_threads)));
        cfg.load.target_cps = ld.get("target_cps").as_uint(cfg.load.target_cps);
        cfg.load.max_concurrent = std::max<uint64_t>(1, ld.get("max_concurrent").as_uint(cfg.load.max_concurrent));
        cfg.load.ramp_up_sec = ld.get("ramp_up_sec").as_double(0.0);
        if (ld.get("ramp_down_sec").is_number()) {
            cfg.load.ramp_down_sec = std::max(0.0, ld.get("ramp_down_sec").as_double(0.0));
            cfg.load.drain_timeout_ms = static_cast<uint64_t>(cfg.load.ramp_down_sec * 1000.0);
        }

        const auto& sc = ld.get("stop_condition");
        if (sc.is_object()) {
            std::string st = to_lower_copy(sc.get("type").as_string_or("duration"));
            if (st == "total_connections" || st == "connections") cfg.load.stop_type = StopType::TotalConnections;
            else if (st == "total_bytes" || st == "bytes") cfg.load.stop_type = StopType::TotalBytes;
            else if (st == "manual") cfg.load.stop_type = StopType::Manual;
            else cfg.load.stop_type = StopType::Duration;

            cfg.load.duration_sec = sc.get("duration_sec").as_double(cfg.load.duration_sec);
            cfg.load.total_connections = sc.get("total_connections").as_uint(0);
            cfg.load.total_bytes = sc.get("total_bytes").as_uint(0);
        }

        std::string cm = to_lower_copy(ld.get("close_mode").as_string_or("graceful_fin"));
        cfg.load.close_mode = (cm == "fast_rst") ? CloseMode::FastRst : CloseMode::GracefulFin;

        std::string dir = to_lower_copy(ld.get("payload_direction").as_string_or("bidirectional"));
        if (dir == "client_to_server") cfg.load.payload_direction = PayloadDirection::ClientToServer;
        else if (dir == "server_to_client") cfg.load.payload_direction = PayloadDirection::ServerToClient;
        else cfg.load.payload_direction = PayloadDirection::Bidirectional;

        cfg.load.io_chunk_bytes = std::clamp<size_t>(static_cast<size_t>(ld.get("io_chunk_bytes").as_uint(4096)), 64, 65536);
        cfg.load.payload_bytes = static_cast<size_t>(ld.get("payload_bytes").as_uint(0));
        cfg.load.request_bytes = static_cast<size_t>(ld.get("request_bytes").as_uint(64));
        cfg.load.response_bytes = static_cast<size_t>(ld.get("response_bytes").as_uint(64));
        cfg.load.requests_per_conn = ld.get("requests_per_conn").as_uint(0);
        cfg.load.think_time_ms = ld.get("think_time_ms").as_uint(0);
        cfg.load.connect_timeout_ms = ld.get("connect_timeout_ms").as_uint(5000);
        cfg.load.drain_timeout_ms = ld.get("drain_timeout_ms").as_uint(3000);
    }

    // TLS
    const auto& tls = root.get("tls");
    if (tls.is_object()) {
        TlsSideConfig base;
        apply_tls_json_layer(tls.get("shared"), base);
        cfg.client_tls = base;
        cfg.server_tls = base;
        apply_tls_json_layer(tls.get("client_overrides"), cfg.client_tls);
        apply_tls_json_layer(tls.get("server_overrides"), cfg.server_tls);

        const auto& sni = tls.get("sni");
        if (sni.is_object()) {
            cfg.sni.mode = parse_sni_mode(sni.get("mode").as_string_or("none"));
            cfg.sni.value = sni.get("value").as_string_or("");
            if (sni.get("list").is_array()) {
                for (const auto& item : sni.get("list").as_array()) {
                    if (item.is_string() && !item.as_string().empty()) {
                        cfg.sni.list.push_back(item.as_string());
                    }
                }
            }
        }

        const auto& pki = tls.get("pki");
        if (pki.is_object()) {
            cfg.pki.mode = pki.get("mode").as_string_or("auto_ephemeral");
            cfg.pki.key_type = pki.get("key_type").as_string_or("ECDSA-P256");
            cfg.pki.ca_pem = pki.get("ca_pem").as_string_or("");
            cfg.pki.server_cert_pem = pki.get("server_cert_pem").as_string_or("");
            cfg.pki.server_key_pem = pki.get("server_key_pem").as_string_or("");
            cfg.pki.client_cert_pem = pki.get("client_cert_pem").as_string_or("");
            cfg.pki.client_key_pem = pki.get("client_key_pem").as_string_or("");
            cfg.pki.ocsp_response_b64 = pki.get("ocsp_response_b64").as_string_or("");
        }
    }

    // Derive run-scoped deterministic ticket key (shared across all worker threads)
    std::string seed_hex = cfg.server_tls.resumption.ticket_seed_hex;
    if (seed_hex.empty()) seed_hex = cfg.client_tls.resumption.ticket_seed_hex;
    cfg.ticket_key = derive_ticket_key(seed_hex);

    return cfg;
}

BuiltSslCtx build_ssl_ctx(const RunConfig& cfg, bool is_server, const PkiBundle* ephemeral_override) {
    BuiltSslCtx result;
    result.runtime = std::make_shared<SslCtxRuntimeData>();
    const TlsSideConfig& side = is_server ? cfg.server_tls : cfg.client_tls;
    const char* role_name = is_server ? "server" : "client";

    int min_ver = parse_tls_version(side.min_version);
    int max_ver = parse_tls_version(side.max_version);
    if (min_ver < 0) {
        result.errors.push_back(std::string(role_name) + ": invalid min_version '" + side.min_version + "'");
        return result;
    }
    if (max_ver < 0) {
        result.errors.push_back(std::string(role_name) + ": invalid max_version '" + side.max_version + "'");
        return result;
    }
    if (min_ver > max_ver) {
        result.errors.push_back(std::string(role_name) + ": min_version (" + side.min_version +
                                ") > max_version (" + side.max_version + ")");
        return result;
    }
    if (side.seclevel < 0 || side.seclevel > 5) {
        result.errors.push_back(std::string(role_name) + ": seclevel must be in 0..5");
        return result;
    }

    // Detect @SECLEVEL vs TLS 1.0/1.1 early with clear error
    if (min_ver <= TLS1_1_VERSION && side.seclevel >= 1) {
        result.errors.push_back(
            std::string(role_name) + ": " + tls_version_to_string(min_ver) +
            " is blocked by OpenSSL @SECLEVEL=" + std::to_string(side.seclevel) +
            ". Lower seclevel to 0 to allow TLS 1.0/1.1.");
        return result;
    }

    OSSL_LIB_CTX* raw_lctx = OSSL_LIB_CTX_new();
    if (!raw_lctx) {
        result.errors.push_back(std::string(role_name) + ": OSSL_LIB_CTX_new failed");
        return result;
    }
    result.libctx.reset(raw_lctx);
    struct LibCtxGuard {
        OSSL_LIB_CTX* prev;
        explicit LibCtxGuard(OSSL_LIB_CTX* cur) : prev(OSSL_LIB_CTX_set0_default(cur)) {}
        ~LibCtxGuard() { OSSL_LIB_CTX_set0_default(prev); }
    } lctx_guard(raw_lctx);

    SSL_CTX* raw_ctx = SSL_CTX_new_ex(raw_lctx, nullptr, is_server ? TLS_server_method() : TLS_client_method());
    if (!raw_ctx) {
        result.errors.push_back(std::string(role_name) + ": SSL_CTX_new failed: " + drain_openssl_errors_joined());
        return result;
    }
    result.ctx.reset(raw_ctx);

    SSL_CTX_set_ex_data(raw_ctx, get_ctx_ex_index(), result.runtime.get());
    SSL_CTX_set_security_level(raw_ctx, side.seclevel);
    SSL_CTX_set_mode(raw_ctx, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    if (SSL_CTX_set_min_proto_version(raw_ctx, min_ver) != 1 ||
        SSL_CTX_set_max_proto_version(raw_ctx, max_ver) != 1) {
        result.errors.push_back(std::string(role_name) + ": failed to set protocol versions: " + drain_openssl_errors_joined());
        return result;
    }

    // Options
    uint64_t set_opts = 0;
    uint64_t clr_opts = 0;
    if (side.server_cipher_preference) set_opts |= SSL_OP_CIPHER_SERVER_PREFERENCE;
    else clr_opts |= SSL_OP_CIPHER_SERVER_PREFERENCE;

    if (side.extended_master_secret) clr_opts |= SSL_OP_NO_EXTENDED_MASTER_SECRET;
    else set_opts |= SSL_OP_NO_EXTENDED_MASTER_SECRET;

    if (side.encrypt_then_mac) clr_opts |= SSL_OP_NO_ENCRYPT_THEN_MAC;
    else set_opts |= SSL_OP_NO_ENCRYPT_THEN_MAC;

    if (side.middlebox_compat) set_opts |= SSL_OP_ENABLE_MIDDLEBOX_COMPAT;
    else clr_opts |= SSL_OP_ENABLE_MIDDLEBOX_COMPAT;

    if (side.allow_renegotiation) {
        set_opts |= SSL_OP_ALLOW_CLIENT_RENEGOTIATION;
        clr_opts |= SSL_OP_NO_RENEGOTIATION;
    } else {
        set_opts |= SSL_OP_NO_RENEGOTIATION;
        clr_opts |= SSL_OP_ALLOW_CLIENT_RENEGOTIATION;
    }

    SSL_CTX_set_options(raw_ctx, set_opts);
    SSL_CTX_clear_options(raw_ctx, clr_opts);

    // Cipher list (TLS <= 1.2)
    bool has_tls12_or_lower = (min_ver <= TLS1_2_VERSION);
    bool has_tls13 = (max_ver >= TLS1_3_VERSION);

    if (has_tls12_or_lower) {
        if (side.cipher_list.empty()) {
            result.errors.push_back(std::string(role_name) + ": TLS <= 1.2 is enabled but cipher_list is empty");
            return result;
        }
        if (SSL_CTX_set_cipher_list(raw_ctx, side.cipher_list.c_str()) != 1) {
            result.errors.push_back(std::string(role_name) + ": SSL_CTX_set_cipher_list('" + side.cipher_list +
                                    "') rejected (check @SECLEVEL=" + std::to_string(side.seclevel) + "): " +
                                    drain_openssl_errors_joined());
            return result;
        }
        STACK_OF(SSL_CIPHER)* csk = SSL_CTX_get_ciphers(raw_ctx);
        int tls12_count = 0;
        if (csk) {
            for (int i = 0; i < sk_SSL_CIPHER_num(csk); ++i) {
                const SSL_CIPHER* c = sk_SSL_CIPHER_value(csk, i);
                const char* v = SSL_CIPHER_get_version(c);
                if (v && std::strcmp(v, "TLSv1.3") != 0) ++tls12_count;
            }
        }
        if (tls12_count == 0) {
            result.errors.push_back(std::string(role_name) + ": no TLS <= 1.2 ciphers active for cipher_list='" +
                                    side.cipher_list + "' at @SECLEVEL=" + std::to_string(side.seclevel));
            return result;
        }
    } else if (!side.cipher_list.empty()) {
        // Still apply if provided, ignore failure if TLS 1.3 only
        SSL_CTX_set_cipher_list(raw_ctx, side.cipher_list.c_str());
        ERR_clear_error();
    }

    // TLS 1.3 ciphersuites
    if (has_tls13) {
        if (side.ciphersuites.empty()) {
            result.errors.push_back(std::string(role_name) + ": TLS 1.3 is enabled but ciphersuites is empty");
            return result;
        }
        if (SSL_CTX_set_ciphersuites(raw_ctx, side.ciphersuites.c_str()) != 1) {
            result.errors.push_back(std::string(role_name) + ": SSL_CTX_set_ciphersuites('" + side.ciphersuites +
                                    "') failed: " + drain_openssl_errors_joined());
            return result;
        }
    }

    // Groups
    if (!side.groups.empty()) {
        if (SSL_CTX_set1_groups_list(raw_ctx, side.groups.c_str()) != 1) {
            result.errors.push_back(std::string(role_name) + ": SSL_CTX_set1_groups_list('" + side.groups +
                                    "') failed: " + drain_openssl_errors_joined());
            return result;
        }
    }

    // Sigalgs
    if (!side.sigalgs.empty()) {
        if (SSL_CTX_set1_sigalgs_list(raw_ctx, side.sigalgs.c_str()) != 1) {
            result.errors.push_back(std::string(role_name) + ": SSL_CTX_set1_sigalgs_list('" + side.sigalgs +
                                    "') failed: " + drain_openssl_errors_joined());
            return result;
        }
    }
    if (!is_server && !side.client_sigalgs.empty()) {
        if (SSL_CTX_set1_client_sigalgs_list(raw_ctx, side.client_sigalgs.c_str()) != 1) {
            result.errors.push_back(std::string(role_name) + ": SSL_CTX_set1_client_sigalgs_list('" + side.client_sigalgs +
                                    "') failed: " + drain_openssl_errors_joined());
            return result;
        }
    }

    // Max send fragment
    if (side.max_send_fragment >= 512 && side.max_send_fragment <= 16384) {
        SSL_CTX_set_max_send_fragment(raw_ctx, side.max_send_fragment);
    } else if (side.max_send_fragment != 0) {
        result.errors.push_back(std::string(role_name) + ": max_send_fragment must be in 512..16384");
        return result;
    }

    // ALPN
    if (!side.alpn.empty()) {
        result.runtime->alpn_wire = build_alpn_wire(side.alpn);
        result.runtime->alpn_enforce = side.alpn_enforce;
        if (!result.runtime->alpn_wire.empty()) {
            if (is_server) {
                SSL_CTX_set_alpn_select_cb(raw_ctx, alpn_select_cb, result.runtime.get());
            } else {
                if (SSL_CTX_set_alpn_protos(raw_ctx, result.runtime->alpn_wire.data(),
                                            static_cast<unsigned int>(result.runtime->alpn_wire.size())) != 0) {
                    result.errors.push_back("client: SSL_CTX_set_alpn_protos failed");
                    return result;
                }
            }
        }
    } else if (is_server && side.alpn_enforce) {
        result.runtime->alpn_enforce = true;
        SSL_CTX_set_alpn_select_cb(raw_ctx, alpn_select_cb, result.runtime.get());
    }

    // Server SNI callback
    if (is_server) {
        SSL_CTX_set_tlsext_servername_callback(raw_ctx, server_sni_cb);
    }

    // Resumption & Tickets
    result.runtime->ticket_key = cfg.ticket_key;
    result.runtime->has_ticket_key = true;
    SSL_CTX_set_timeout(raw_ctx, static_cast<long>(std::max<uint64_t>(1, side.resumption.ticket_lifetime_sec)));
    SSL_CTX_sess_set_cache_size(raw_ctx, 65536);

    switch (side.resumption.mode) {
        case ResumptionMode::None:
            SSL_CTX_set_session_cache_mode(raw_ctx, SSL_SESS_CACHE_OFF);
            SSL_CTX_set_options(raw_ctx, SSL_OP_NO_TICKET);
            if (is_server) SSL_CTX_set_num_tickets(raw_ctx, 0);
            break;
        case ResumptionMode::SessionId:
            SSL_CTX_set_options(raw_ctx, SSL_OP_NO_TICKET);
            if (is_server) {
                SSL_CTX_set_session_cache_mode(raw_ctx, SSL_SESS_CACHE_SERVER);
                SSL_CTX_set_num_tickets(raw_ctx, 0);
            } else {
                SSL_CTX_set_session_cache_mode(raw_ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
            }
            break;
        case ResumptionMode::Tickets:
            SSL_CTX_clear_options(raw_ctx, SSL_OP_NO_TICKET);
            if (is_server) {
                // SSL_SESS_CACHE_SERVER | SSL_SESS_CACHE_NO_INTERNAL enables stateless TLS 1.3 PSK tickets & TLS 1.2 RFC 5077 without storing in internal stateful cache
                SSL_CTX_set_session_cache_mode(raw_ctx, SSL_SESS_CACHE_SERVER | SSL_SESS_CACHE_NO_INTERNAL);
                SSL_CTX_set_num_tickets(raw_ctx, std::max(1, side.resumption.num_tickets));
                SSL_CTX_set_tlsext_ticket_key_evp_cb(raw_ctx, ticket_key_evp_cb);
            } else {
                SSL_CTX_set_session_cache_mode(raw_ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
            }
            break;
        case ResumptionMode::Both:
            SSL_CTX_clear_options(raw_ctx, SSL_OP_NO_TICKET);
            if (is_server) {
                SSL_CTX_set_session_cache_mode(raw_ctx, SSL_SESS_CACHE_SERVER);
                SSL_CTX_set_num_tickets(raw_ctx, std::max(1, side.resumption.num_tickets));
                SSL_CTX_set_tlsext_ticket_key_evp_cb(raw_ctx, ticket_key_evp_cb);
            } else {
                SSL_CTX_set_session_cache_mode(raw_ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
            }
            break;
    }

    // Early data
    if (side.early_data) {
        if (is_server) {
            SSL_CTX_set_max_early_data(raw_ctx, 16384);
            SSL_CTX_set_recv_max_early_data(raw_ctx, 16384);
        }
    }

    // PKI loading
    const std::string& ca_pem = ephemeral_override ? ephemeral_override->ca_pem : cfg.pki.ca_pem;
    const std::string& srv_cert = ephemeral_override ? ephemeral_override->server_cert_pem : cfg.pki.server_cert_pem;
    const std::string& srv_key = ephemeral_override ? ephemeral_override->server_key_pem : cfg.pki.server_key_pem;
    const std::string& cli_cert = ephemeral_override ? ephemeral_override->client_cert_pem : cfg.pki.client_cert_pem;
    const std::string& cli_key = ephemeral_override ? ephemeral_override->client_key_pem : cfg.pki.client_key_pem;
    const std::string& ocsp_b64 = ephemeral_override ? ephemeral_override->ocsp_response_b64 : cfg.pki.ocsp_response_b64;

    if (!load_ca_bundle(raw_ctx, ca_pem, is_server && side.mtls_verify != MtlsVerifyMode::None, result.errors)) {
        return result;
    }

    if (is_server) {
        if (srv_cert.empty() || srv_key.empty()) {
            result.errors.push_back("server: server_cert_pem and server_key_pem are required");
            return result;
        }
        if (!load_cert_and_key(raw_ctx, srv_cert, srv_key, "server", result.errors)) {
            return result;
        }

        if (side.mtls_verify == MtlsVerifyMode::Required) {
            if (ca_pem.empty()) {
                result.errors.push_back("server: mTLS required but ca_pem is empty");
                return result;
            }
            SSL_CTX_set_verify(raw_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        } else if (side.mtls_verify == MtlsVerifyMode::Optional) {
            SSL_CTX_set_verify(raw_ctx, SSL_VERIFY_PEER, nullptr);
        } else {
            SSL_CTX_set_verify(raw_ctx, SSL_VERIFY_NONE, nullptr);
        }
        SSL_CTX_set_verify_depth(raw_ctx, std::max(1, side.verify_depth));

        if (side.ocsp_stapling.server_staple) {
            result.runtime->ocsp_der = base64_decode(ocsp_b64);
            if (result.runtime->ocsp_der.empty()) {
                result.warnings.push_back("server: ocsp_stapling.server_staple is true but ocsp_response_b64 is empty/invalid");
            }
            SSL_CTX_set_tlsext_status_cb(raw_ctx, server_ocsp_status_cb);
            SSL_CTX_set_tlsext_status_arg(raw_ctx, result.runtime.get());
        }
    } else {
        // Client cert if mTLS or provided
        if (!cli_cert.empty() || !cli_key.empty()) {
            if (!load_cert_and_key(raw_ctx, cli_cert, cli_key, "client", result.errors)) {
                return result;
            }
        }

        bool need_server_verify = (side.mtls_verify != MtlsVerifyMode::None) ||
                                  side.verify_hostname ||
                                  side.ocsp_stapling.client_require;
        if (need_server_verify) {
            if (ca_pem.empty()) {
                result.warnings.push_back("client: verification enabled without ca_pem; peer verification may fail");
            }
            SSL_CTX_set_verify(raw_ctx, SSL_VERIFY_PEER, nullptr);
        } else {
            SSL_CTX_set_verify(raw_ctx, SSL_VERIFY_NONE, nullptr);
        }
        SSL_CTX_set_verify_depth(raw_ctx, std::max(1, side.verify_depth));

        if (side.ocsp_stapling.client_require) {
            result.runtime->ocsp_client_require = true;
            SSL_CTX_set_tlsext_status_cb(raw_ctx, client_ocsp_status_cb);
            SSL_CTX_set_tlsext_status_arg(raw_ctx, result.runtime.get());
        }
    }

    // Raw SSL_CONF_CTX passthrough
    if (!side.ssl_conf_cmds.empty()) {
        std::unique_ptr<SSL_CONF_CTX, decltype(&SSL_CONF_CTX_free)> cctx(SSL_CONF_CTX_new(), &SSL_CONF_CTX_free);
        if (!cctx) {
            result.errors.push_back("SSL_CONF_CTX_new failed");
            return result;
        }
        SSL_CONF_CTX_set_flags(cctx.get(),
                               SSL_CONF_FLAG_FILE | (is_server ? SSL_CONF_FLAG_SERVER : SSL_CONF_FLAG_CLIENT));
        SSL_CONF_CTX_set_ssl_ctx(cctx.get(), raw_ctx);
        for (const auto& [cmd, val] : side.ssl_conf_cmds) {
            int rc = SSL_CONF_cmd(cctx.get(), cmd.c_str(), val.c_str());
            if (rc <= 0) {
                result.errors.push_back(std::string(role_name) + ": SSL_CONF_cmd('" + cmd + "', '" + val +
                                        "') failed: " + drain_openssl_errors_joined());
                return result;
            }
        }
        if (SSL_CONF_CTX_finish(cctx.get()) != 1) {
            result.errors.push_back(std::string(role_name) + ": SSL_CONF_CTX_finish failed: " + drain_openssl_errors_joined());
            return result;
        }
    }

    ERR_clear_error();
    return result;
}

ValidationResult validate_and_dry_run(const RunConfig& cfg) {
    ValidationResult res;

    if (cfg.network.server_ports.empty()) {
        res.errors.push_back("network.server_ports must not be empty");
    }
    try {
        (void)CidrBlock::parse(cfg.network.client_cidr, cfg.network.strip_host_edges);
    } catch (const std::exception& e) {
        res.errors.push_back(std::string("Invalid network.client_cidr: ") + e.what());
    }
    try {
        (void)CidrBlock::parse(cfg.network.server_cidr, cfg.network.strip_host_edges);
    } catch (const std::exception& e) {
        res.errors.push_back(std::string("Invalid network.server_cidr: ") + e.what());
    }

    // If auto_ephemeral and PEMs aren't populated yet, generate temporary PKI for dry-run
    PkiBundle temp_pki;
    const PkiBundle* pki_ptr = nullptr;
    if (cfg.pki.server_cert_pem.empty() && cfg.pki.mode == "auto_ephemeral") {
        try {
            PkiRequest req;
            req.key_type = parse_pki_key_type(cfg.pki.key_type);
            if (!cfg.sni.value.empty()) req.san_dns.push_back(cfg.sni.value);
            for (const auto& s : cfg.sni.list) req.san_dns.push_back(s);
            try {
                CidrBlock sb = CidrBlock::parse(cfg.network.server_cidr, cfg.network.strip_host_edges);
                for (uint64_t i = 0; i < std::min<uint64_t>(sb.count, 64); ++i) {
                    req.san_ips.push_back(format_ipv4(sb.at(i)));
                }
            } catch (...) {}
            req.generate_client_cert = (cfg.server_tls.mtls_verify != MtlsVerifyMode::Required)
                                           ? true
                                           : true;
            req.generate_ocsp_response = cfg.server_tls.ocsp_stapling.server_staple;
            temp_pki = generate_ephemeral_pki(req);
            pki_ptr = &temp_pki;
        } catch (const std::exception& e) {
            res.errors.push_back(std::string("Ephemeral PKI generation failed: ") + e.what());
            return res;
        }
    }

    BuiltSslCtx server_ctx = build_ssl_ctx(cfg, true, pki_ptr);
    BuiltSslCtx client_ctx = build_ssl_ctx(cfg, false, pki_ptr);

    res.warnings.insert(res.warnings.end(), server_ctx.warnings.begin(), server_ctx.warnings.end());
    res.warnings.insert(res.warnings.end(), client_ctx.warnings.begin(), client_ctx.warnings.end());

    if (!server_ctx.errors.empty() || !client_ctx.errors.empty()) {
        if (cfg.allow_mismatch_negative_test && server_ctx.ctx && client_ctx.ctx) {
            for (auto& e : server_ctx.errors) res.warnings.push_back("[negative_test] " + e);
            for (auto& e : client_ctx.errors) res.warnings.push_back("[negative_test] " + e);
        } else {
            res.errors.insert(res.errors.end(), server_ctx.errors.begin(), server_ctx.errors.end());
            res.errors.insert(res.errors.end(), client_ctx.errors.begin(), client_ctx.errors.end());
        }
    }

    if (!res.errors.empty() || !server_ctx.ctx || !client_ctx.ctx) {
        res.valid = false;
        return res;
    }

    // In-memory BIO_new_bio_pair dry-run TLS handshake
    std::unique_ptr<SSL, decltype(&SSL_free)> sssl(SSL_new(server_ctx.ctx.get()), &SSL_free);
    std::unique_ptr<SSL, decltype(&SSL_free)> cssl(SSL_new(client_ctx.ctx.get()), &SSL_free);
    if (!sssl || !cssl) {
        res.errors.push_back("SSL_new failed during dry-run handshake");
        return res;
    }

    std::string host_sni;
    uint32_t cip = 0, sip = 0;
    bool has_sip = false;
    try {
        cip = CidrBlock::parse(cfg.network.client_cidr, cfg.network.strip_host_edges).at(0);
        sip = CidrBlock::parse(cfg.network.server_cidr, cfg.network.strip_host_edges).at(0);
        has_sip = true;
    } catch (...) {}
    if (cfg.sni.mode != SniMode::None) {
        uint16_t sp = cfg.network.server_ports.empty() ? 443 : cfg.network.server_ports[0];
        host_sni = cfg.sni.resolve_for_tuple(cip, sip, sp, 0);
        if (!host_sni.empty()) {
            SSL_set_tlsext_host_name(cssl.get(), host_sni.c_str());
        }
    }
    if (cfg.client_tls.verify_hostname) {
        if (!host_sni.empty()) {
            SSL_set1_host(cssl.get(), host_sni.c_str());
        } else if (has_sip) {
            struct in_addr srv_addr{};
            srv_addr.s_addr = htonl(sip);
            X509_VERIFY_PARAM_set1_ip(SSL_get0_param(cssl.get()),
                                      reinterpret_cast<const unsigned char*>(&srv_addr),
                                      sizeof(srv_addr));
        } else {
            SSL_set1_host(cssl.get(), "localhost");
        }
    }
    if (cfg.client_tls.ocsp_stapling.client_require) {
        SSL_set_tlsext_status_type(cssl.get(), TLSEXT_STATUSTYPE_ocsp);
    }

    BIO* cbio = nullptr;
    BIO* sbio = nullptr;
    if (BIO_new_bio_pair(&cbio, 0, &sbio, 0) != 1) {
        res.errors.push_back("BIO_new_bio_pair failed");
        return res;
    }
    SSL_set_bio(cssl.get(), cbio, cbio);
    SSL_set_bio(sssl.get(), sbio, sbio);
    SSL_set_connect_state(cssl.get());
    SSL_set_accept_state(sssl.get());

    bool ok = false;
    std::string hs_err;
    for (int iter = 0; iter < 64; ++iter) {
        int cr = SSL_do_handshake(cssl.get());
        int sr = SSL_do_handshake(sssl.get());
        if (cr == 1 && sr == 1) {
            ok = true;
            break;
        }
        if (cr <= 0) {
            int err = SSL_get_error(cssl.get(), cr);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                long vr = SSL_get_verify_result(cssl.get());
                hs_err = "client handshake failed: " + drain_openssl_errors_joined();
                if (vr != X509_V_OK) {
                    hs_err += " (verify=" + std::string(X509_verify_cert_error_string(vr)) + ")";
                }
                break;
            }
        }
        if (sr <= 0) {
            int err = SSL_get_error(sssl.get(), sr);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                long vr = SSL_get_verify_result(sssl.get());
                hs_err = "server handshake failed: " + drain_openssl_errors_joined();
                if (vr != X509_V_OK) {
                    hs_err += " (verify=" + std::string(X509_verify_cert_error_string(vr)) + ")";
                }
                break;
            }
        }
    }
    ERR_clear_error();

    if (!ok) {
        if (hs_err.empty()) hs_err = "BIO_pair dry-run handshake did not complete";
        if (cfg.allow_mismatch_negative_test) {
            res.warnings.push_back("[negative_test_mismatch] " + hs_err);
            res.valid = true;
        } else {
            res.errors.push_back(hs_err);
            res.valid = false;
        }
        return res;
    }

    res.valid = true;
    const char* ver = SSL_get_version(cssl.get());
    const SSL_CIPHER* ciph = SSL_get_current_cipher(cssl.get());
    res.negotiated_version = ver ? ver : "";
    res.negotiated_cipher = ciph ? SSL_CIPHER_get_name(ciph) : "";

    const unsigned char* alpn_data = nullptr;
    unsigned int alpn_len = 0;
    SSL_get0_alpn_selected(cssl.get(), &alpn_data, &alpn_len);
    if (alpn_data && alpn_len > 0) {
        res.negotiated_alpn.assign(reinterpret_cast<const char*>(alpn_data), alpn_len);
    }

    return res;
}

JsonValue ValidationResult::to_json() const {
    JsonValue obj = JsonValue::object();
    obj["valid"] = valid;

    JsonValue errs = JsonValue::array();
    for (const auto& e : errors) errs.push_back(e);
    obj["errors"] = std::move(errs);

    JsonValue warns = JsonValue::array();
    for (const auto& w : warnings) warns.push_back(w);
    obj["warnings"] = std::move(warns);

    obj["negotiated_version"] = negotiated_version;
    obj["negotiated_cipher"] = negotiated_cipher;
    obj["negotiated_alpn"] = negotiated_alpn;
    return obj;
}

} // namespace tlsgen
