#include "tls/capabilities.hpp"

#include <cstring>
#include <memory>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <set>
#include <unordered_set>

namespace tlsgen {

namespace {

using SslCtxPtr = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
using SslPtr = std::unique_ptr<SSL, decltype(&SSL_free)>;
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;

struct ProbeCert {
    X509Ptr cert{nullptr, &X509_free};
    EvpPkeyPtr pkey{nullptr, &EVP_PKEY_free};
};

ProbeCert make_probe_ec_cert() {
    ProbeCert res;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    if (!pctx) return res;
    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_keygen_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_secp521r1) <= 0 ||
        EVP_PKEY_keygen(pctx, &raw_pkey) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return res;
    }
    EVP_PKEY_CTX_free(pctx);
    res.pkey.reset(raw_pkey);

    X509* x = X509_new();
    if (!x) return res;
    res.cert.reset(x);

    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_get_notBefore(x), -60);
    X509_gmtime_adj(X509_get_notAfter(x), 86400);
    X509_set_pubkey(x, raw_pkey);

    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("probe.local"), -1, -1, 0);
    X509_set_issuer_name(x, name);
    if (X509_sign(x, raw_pkey, EVP_sha512()) <= 0) {
        res.cert.reset();
    }
    return res;
}

bool probe_protocol_at_seclevel(int proto_ver, int seclevel, const ProbeCert& rsa) {
    if (!rsa.cert || !rsa.pkey) return false;
    SslCtxPtr sctx(SSL_CTX_new(TLS_server_method()), &SSL_CTX_free);
    SslCtxPtr cctx(SSL_CTX_new(TLS_client_method()), &SSL_CTX_free);
    if (!sctx || !cctx) return false;

    SSL_CTX_set_security_level(sctx.get(), seclevel);
    SSL_CTX_set_security_level(cctx.get(), seclevel);

    if (SSL_CTX_set_min_proto_version(sctx.get(), proto_ver) != 1 ||
        SSL_CTX_set_max_proto_version(sctx.get(), proto_ver) != 1 ||
        SSL_CTX_set_min_proto_version(cctx.get(), proto_ver) != 1 ||
        SSL_CTX_set_max_proto_version(cctx.get(), proto_ver) != 1) {
        return false;
    }

    if (seclevel == 0) {
        SSL_CTX_set_cipher_list(sctx.get(), "ALL:COMPLEMENTOFALL:@SECLEVEL=0");
        SSL_CTX_set_cipher_list(cctx.get(), "ALL:COMPLEMENTOFALL:@SECLEVEL=0");
    }

    if (SSL_CTX_use_certificate(sctx.get(), rsa.cert.get()) != 1 ||
        SSL_CTX_use_PrivateKey(sctx.get(), rsa.pkey.get()) != 1) {
        return false;
    }

    SslPtr sssl(SSL_new(sctx.get()), &SSL_free);
    SslPtr cssl(SSL_new(cctx.get()), &SSL_free);
    if (!sssl || !cssl) return false;

    BIO* cbio = nullptr;
    BIO* sbio = nullptr;
    if (BIO_new_bio_pair(&cbio, 0, &sbio, 0) != 1) return false;

    SSL_set_bio(cssl.get(), cbio, cbio);
    SSL_set_bio(sssl.get(), sbio, sbio);
    SSL_set_connect_state(cssl.get());
    SSL_set_accept_state(sssl.get());

    for (int iter = 0; iter < 32; ++iter) {
        int cr = SSL_do_handshake(cssl.get());
        int sr = SSL_do_handshake(sssl.get());
        if (cr == 1 && sr == 1) {
            ERR_clear_error();
            return true;
        }
        if (cr <= 0) {
            int err = SSL_get_error(cssl.get(), cr);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                ERR_clear_error();
                return false;
            }
        }
        if (sr <= 0) {
            int err = SSL_get_error(sssl.get(), sr);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                ERR_clear_error();
                return false;
            }
        }
    }
    ERR_clear_error();
    return false;
}

int probe_tls12_cipher_max_seclevel(const char* name) {
    SslCtxPtr ctx(SSL_CTX_new(TLS_method()), &SSL_CTX_free);
    if (!ctx) return 0;
    SSL_CTX_set_min_proto_version(ctx.get(), TLS1_VERSION);
    SSL_CTX_set_max_proto_version(ctx.get(), TLS1_2_VERSION);

    for (int lvl = 5; lvl >= 0; --lvl) {
        SSL_CTX_set_security_level(ctx.get(), lvl);
        if (SSL_CTX_set_cipher_list(ctx.get(), name) == 1) {
            STACK_OF(SSL_CIPHER)* sk = SSL_CTX_get_ciphers(ctx.get());
            if (sk && sk_SSL_CIPHER_num(sk) > 0) {
                // Ensure we didn't match a TLSv1.3 cipher only
                for (int i = 0; i < sk_SSL_CIPHER_num(sk); ++i) {
                    const SSL_CIPHER* c = sk_SSL_CIPHER_value(sk, i);
                    if (std::strcmp(SSL_CIPHER_get_name(c), name) == 0) {
                        ERR_clear_error();
                        return lvl;
                    }
                }
            }
        }
    }
    ERR_clear_error();
    return 0;
}

int probe_tls13_cipher_max_seclevel(const char* name) {
    SslCtxPtr ctx(SSL_CTX_new(TLS_method()), &SSL_CTX_free);
    if (!ctx) return -1;
    SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION);

    for (int lvl = 5; lvl >= 0; --lvl) {
        SSL_CTX_set_security_level(ctx.get(), lvl);
        if (SSL_CTX_set_ciphersuites(ctx.get(), name) == 1) {
            STACK_OF(SSL_CIPHER)* sk = SSL_CTX_get_ciphers(ctx.get());
            if (sk) {
                for (int i = 0; i < sk_SSL_CIPHER_num(sk); ++i) {
                    const SSL_CIPHER* c = sk_SSL_CIPHER_value(sk, i);
                    if (std::strcmp(SSL_CIPHER_get_name(c), name) == 0) {
                        ERR_clear_error();
                        return lvl;
                    }
                }
            }
        }
    }
    ERR_clear_error();
    return -1;
}

bool probe_group_at_seclevel(const char* name, int seclevel) {
    SslCtxPtr ctx(SSL_CTX_new(TLS_method()), &SSL_CTX_free);
    if (!ctx) return false;
    SSL_CTX_set_security_level(ctx.get(), seclevel);
    bool ok = (SSL_CTX_set1_groups_list(ctx.get(), name) == 1);
    ERR_clear_error();
    return ok;
}

bool probe_sigalg_at_seclevel(const char* name, int seclevel) {
    SslCtxPtr ctx(SSL_CTX_new(TLS_method()), &SSL_CTX_free);
    if (!ctx) return false;
    SSL_CTX_set_security_level(ctx.get(), seclevel);
    bool ok = (SSL_CTX_set1_sigalgs_list(ctx.get(), name) == 1);
    ERR_clear_error();
    return ok;
}

std::string nid_to_name(int nid) {
    if (nid == NID_undef) return "NONE";
    const char* sn = OBJ_nid2sn(nid);
    return sn ? std::string(sn) : ("NID_" + std::to_string(nid));
}

} // namespace

TlsCapabilities discover_tls_capabilities() {
    TlsCapabilities caps;
    caps.openssl_version = OpenSSL_version(OPENSSL_VERSION);

    {
        SslCtxPtr def_ctx(SSL_CTX_new(TLS_method()), &SSL_CTX_free);
        if (def_ctx) {
            caps.default_seclevel = SSL_CTX_get_security_level(def_ctx.get());
        }
    }

    // 1. Probe protocols at @SECLEVEL=0..5 via real BIO_pair handshakes using ECDSA P-521 (256-bit security)
    ProbeCert probe_cert = make_probe_ec_cert();
    struct ProtoDef { const char* name; int ver; };
    const ProtoDef proto_defs[] = {
        {"TLSv1", TLS1_VERSION},
        {"TLSv1.1", TLS1_1_VERSION},
        {"TLSv1.2", TLS1_2_VERSION},
        {"TLSv1.3", TLS1_3_VERSION},
    };
    for (const auto& pd : proto_defs) {
        ProtocolCap pc;
        pc.name = pd.name;
        pc.version_id = pd.ver;
        int max_lvl = -1;
        for (int lvl = 5; lvl >= 0; --lvl) {
            if (probe_protocol_at_seclevel(pd.ver, lvl, probe_cert)) {
                max_lvl = lvl;
                break;
            }
        }
        pc.supported_seclevel0 = probe_protocol_at_seclevel(pd.ver, 0, probe_cert);
        pc.supported_seclevel2 = probe_protocol_at_seclevel(pd.ver, 2, probe_cert);
        pc.max_seclevel = max_lvl;
        pc.max_supported_seclevel = max_lvl;
        pc.min_seclevel = max_lvl;
        caps.protocols.push_back(std::move(pc));
    }

    // 2. Probe all TLS 1.0 - 1.2 ciphers
    {
        SslCtxPtr ctx(SSL_CTX_new(TLS_method()), &SSL_CTX_free);
        if (ctx) {
            SSL_CTX_set_security_level(ctx.get(), 0);
            SSL_CTX_set_min_proto_version(ctx.get(), 0);
            SSL_CTX_set_max_proto_version(ctx.get(), TLS1_2_VERSION);
            SSL_CTX_set_cipher_list(ctx.get(), "ALL:COMPLEMENTOFALL:@SECLEVEL=0");

            STACK_OF(SSL_CIPHER)* sk = SSL_CTX_get_ciphers(ctx.get());
            std::unordered_set<std::string> seen;
            if (sk) {
                for (int i = 0; i < sk_SSL_CIPHER_num(sk); ++i) {
                    const SSL_CIPHER* c = sk_SSL_CIPHER_value(sk, i);
                    const char* ver = SSL_CIPHER_get_version(c);
                    if (ver && std::strcmp(ver, "TLSv1.3") == 0) continue;
                    const char* name = SSL_CIPHER_get_name(c);
                    if (!name || !seen.insert(name).second) continue;

                    CipherCap cc;
                    cc.name = name;
                    const char* std_name = SSL_CIPHER_standard_name(c);
                    cc.iana_name = std_name ? std_name : name;
                    cc.protocol = ver ? ver : "";
                    cc.kx = nid_to_name(SSL_CIPHER_get_kx_nid(c));
                    cc.auth = nid_to_name(SSL_CIPHER_get_auth_nid(c));
                    cc.bits = SSL_CIPHER_get_bits(c, &cc.alg_bits);
                    cc.max_seclevel = probe_tls12_cipher_max_seclevel(name);
                    cc.min_seclevel = cc.max_seclevel;
                    cc.allowed_at_default = (cc.max_seclevel >= caps.default_seclevel);
                    caps.tls12_ciphers.push_back(std::move(cc));
                }
            }
        }
    }

    // 3. Probe all TLS 1.3 ciphersuites
    {
        std::vector<std::string> candidates = {
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_128_CCM_SHA256",
            "TLS_AES_128_CCM_8_SHA256"
        };
        std::unordered_set<std::string> seen;
        // Also inspect SSL_CTX_get_ciphers at TLS 1.3
        SslCtxPtr ctx(SSL_CTX_new(TLS_method()), &SSL_CTX_free);
        if (ctx) {
            SSL_CTX_set_security_level(ctx.get(), 0);
            SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION);
            SSL_CTX_set_max_proto_version(ctx.get(), TLS1_3_VERSION);
            SSL_CTX_set_ciphersuites(ctx.get(),
                "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256:TLS_AES_128_CCM_8_SHA256");
            STACK_OF(SSL_CIPHER)* sk = SSL_CTX_get_ciphers(ctx.get());
            if (sk) {
                for (int i = 0; i < sk_SSL_CIPHER_num(sk); ++i) {
                    const SSL_CIPHER* c = sk_SSL_CIPHER_value(sk, i);
                    const char* ver = SSL_CIPHER_get_version(c);
                    if (!ver || std::strcmp(ver, "TLSv1.3") != 0) continue;
                    const char* name = SSL_CIPHER_get_name(c);
                    if (!name || !seen.insert(name).second) continue;
                    int max_lvl = probe_tls13_cipher_max_seclevel(name);
                    if (max_lvl >= 0) {
                        CipherCap cc;
                        cc.name = name;
                        const char* std_name = SSL_CIPHER_standard_name(c);
                        cc.iana_name = std_name ? std_name : name;
                        cc.protocol = "TLSv1.3";
                        cc.kx = "ANY";
                        cc.auth = "ANY";
                        cc.bits = SSL_CIPHER_get_bits(c, &cc.alg_bits);
                        cc.max_seclevel = max_lvl;
                        cc.min_seclevel = max_lvl;
                        cc.allowed_at_default = (cc.max_seclevel >= caps.default_seclevel);
                        caps.tls13_ciphersuites.push_back(std::move(cc));
                    }
                }
            }
        }
        // Check any candidate not yet discovered
        for (const auto& cand : candidates) {
            if (seen.count(cand)) continue;
            int max_lvl = probe_tls13_cipher_max_seclevel(cand.c_str());
            if (max_lvl >= 0) {
                CipherCap cc;
                cc.name = cand;
                cc.iana_name = cand;
                cc.protocol = "TLSv1.3";
                cc.kx = "ANY";
                cc.auth = "ANY";
                cc.bits = (cand.find("256") != std::string::npos || cand.find("CHACHA") != std::string::npos) ? 256 : 128;
                cc.alg_bits = cc.bits;
                cc.max_seclevel = max_lvl;
                cc.min_seclevel = max_lvl;
                cc.allowed_at_default = (cc.max_seclevel >= caps.default_seclevel);
                caps.tls13_ciphersuites.push_back(std::move(cc));
            }
        }
    }

    // 4. Probe supported groups / curves
    {
        std::vector<std::pair<std::string, int>> group_candidates = {
            {"X25519", NID_X25519},
            {"X448", NID_X448},
            {"secp256r1", NID_X9_62_prime256v1},
            {"secp384r1", NID_secp384r1},
            {"secp521r1", NID_secp521r1},
            {"secp256k1", NID_secp256k1},
            {"ffdhe2048", NID_ffdhe2048},
            {"ffdhe3072", NID_ffdhe3072},
            {"ffdhe4096", NID_ffdhe4096},
            {"ffdhe6144", NID_ffdhe6144},
            {"ffdhe8192", NID_ffdhe8192},
        };
        std::unordered_set<int> seen_nids;
        std::unordered_set<std::string> seen_names;
        for (const auto& [name, nid] : group_candidates) {
            bool s0 = probe_group_at_seclevel(name.c_str(), 0);
            bool s2 = probe_group_at_seclevel(name.c_str(), 2);
            if (s0 || s2) {
                GroupCap gc;
                gc.name = name;
                gc.nid = nid;
                gc.supported_seclevel0 = s0;
                gc.supported_seclevel2 = s2;
                caps.groups.push_back(std::move(gc));
                seen_nids.insert(nid);
                seen_names.insert(name);
            }
        }

        size_t ncurves = EC_get_builtin_curves(nullptr, 0);
        if (ncurves > 0) {
            std::vector<EC_builtin_curve> curves(ncurves);
            EC_get_builtin_curves(curves.data(), ncurves);
            for (const auto& c : curves) {
                if (seen_nids.count(c.nid)) continue;
                const char* sn = OBJ_nid2sn(c.nid);
                if (!sn) continue;
                std::string name(sn);
                if (seen_names.count(name)) continue;
                bool s0 = probe_group_at_seclevel(name.c_str(), 0);
                bool s2 = probe_group_at_seclevel(name.c_str(), 2);
                if (s0 || s2) {
                    GroupCap gc;
                    gc.name = name;
                    gc.nid = c.nid;
                    gc.supported_seclevel0 = s0;
                    gc.supported_seclevel2 = s2;
                    caps.groups.push_back(std::move(gc));
                    seen_nids.insert(c.nid);
                    seen_names.insert(name);
                }
            }
        }
    }

    // 5. Probe signature algorithms
    {
        const std::vector<std::string> sigalg_candidates = {
            "ECDSA+SHA256",
            "ECDSA+SHA384",
            "ECDSA+SHA512",
            "RSA-PSS+SHA256",
            "RSA-PSS+SHA384",
            "RSA-PSS+SHA512",
            "RSA+SHA256",
            "RSA+SHA384",
            "RSA+SHA512",
            "Ed25519",
            "Ed448",
            "RSA+SHA1",
            "ECDSA+SHA1",
            "DSA+SHA256",
            "DSA+SHA1"
        };
        for (const auto& sa : sigalg_candidates) {
            bool s0 = probe_sigalg_at_seclevel(sa.c_str(), 0);
            bool s2 = probe_sigalg_at_seclevel(sa.c_str(), 2);
            if (s0 || s2) {
                SigalgCap sc;
                sc.name = sa;
                sc.supported_seclevel0 = s0;
                sc.supported_seclevel2 = s2;
                caps.sigalgs.push_back(std::move(sc));
            }
        }
    }

    ERR_clear_error();
    return caps;
}

JsonValue TlsCapabilities::to_json() const {
    JsonValue root = JsonValue::object();
    root["openssl_version"] = openssl_version;
    root["default_seclevel"] = default_seclevel;

    JsonValue protos = JsonValue::array();
    for (const auto& p : protocols) {
        JsonValue item = JsonValue::object();
        item["name"] = p.name;
        item["version_id"] = p.version_id;
        item["supported_seclevel0"] = p.supported_seclevel0;
        item["supported_seclevel2"] = p.supported_seclevel2;
        item["max_seclevel"] = p.max_seclevel;
        item["max_supported_seclevel"] = p.max_supported_seclevel;
        item["min_seclevel"] = p.min_seclevel;
        protos.push_back(std::move(item));
    }
    root["protocols"] = std::move(protos);

    auto cipher_to_json = [](const CipherCap& c) {
        JsonValue item = JsonValue::object();
        item["name"] = c.name;
        item["iana_name"] = c.iana_name;
        item["protocol"] = c.protocol;
        item["kx"] = c.kx;
        item["auth"] = c.auth;
        item["bits"] = c.bits;
        item["alg_bits"] = c.alg_bits;
        item["max_seclevel"] = c.max_seclevel;
        item["min_seclevel"] = c.min_seclevel;
        item["allowed_at_default"] = c.allowed_at_default;
        return item;
    };

    JsonValue c12 = JsonValue::array();
    for (const auto& c : tls12_ciphers) c12.push_back(cipher_to_json(c));
    root["tls12_ciphers"] = std::move(c12);

    JsonValue c13 = JsonValue::array();
    for (const auto& c : tls13_ciphersuites) c13.push_back(cipher_to_json(c));
    root["tls13_ciphersuites"] = std::move(c13);

    JsonValue grps = JsonValue::array();
    for (const auto& g : groups) {
        JsonValue item = JsonValue::object();
        item["name"] = g.name;
        item["nid"] = g.nid;
        item["supported_seclevel0"] = g.supported_seclevel0;
        item["supported_seclevel2"] = g.supported_seclevel2;
        grps.push_back(std::move(item));
    }
    root["groups"] = std::move(grps);

    JsonValue sigs = JsonValue::array();
    for (const auto& s : sigalgs) {
        JsonValue item = JsonValue::object();
        item["name"] = s.name;
        item["supported_seclevel0"] = s.supported_seclevel0;
        item["supported_seclevel2"] = s.supported_seclevel2;
        sigs.push_back(std::move(item));
    }
    root["sigalgs"] = std::move(sigs);

    return root;
}

} // namespace tlsgen
