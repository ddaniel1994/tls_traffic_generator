#include "tls/pki.hpp"
#include "common/ip_pool.hpp"
#include "tls/error_classify.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <memory>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <set>
#include <stdexcept>

namespace tlsgen {

namespace {

using BioPtr = std::unique_ptr<BIO, decltype(&BIO_free_all)>;
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
using X509ExtPtr = std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)>;
using OcspBasicPtr = std::unique_ptr<OCSP_BASICRESP, decltype(&OCSP_BASICRESP_free)>;
using OcspRespPtr = std::unique_ptr<OCSP_RESPONSE, decltype(&OCSP_RESPONSE_free)>;
using OcspCertIdPtr = std::unique_ptr<OCSP_CERTID, decltype(&OCSP_CERTID_free)>;
using Asn1TimePtr = std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)>;

EvpPkeyPtr generate_key(PkiKeyType kt) {
    EVP_PKEY_CTX* pctx = nullptr;
    switch (kt) {
        case PkiKeyType::RSA2048:
        case PkiKeyType::RSA4096: {
            pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
            if (!pctx) throw std::runtime_error("EVP_PKEY_CTX_new_id(RSA) failed");
            int bits = (kt == PkiKeyType::RSA4096) ? 4096 : 2048;
            if (EVP_PKEY_keygen_init(pctx) <= 0 ||
                EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, bits) <= 0) {
                EVP_PKEY_CTX_free(pctx);
                throw std::runtime_error("RSA keygen setup failed: " + drain_openssl_errors_joined());
            }
            break;
        }
        case PkiKeyType::ECDSA_P256:
        case PkiKeyType::ECDSA_P384: {
            pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
            if (!pctx) throw std::runtime_error("EVP_PKEY_CTX_new_id(EC) failed");
            int nid = (kt == PkiKeyType::ECDSA_P384) ? NID_secp384r1 : NID_X9_62_prime256v1;
            if (EVP_PKEY_keygen_init(pctx) <= 0 ||
                EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, nid) <= 0) {
                EVP_PKEY_CTX_free(pctx);
                throw std::runtime_error("EC keygen setup failed: " + drain_openssl_errors_joined());
            }
            break;
        }
        case PkiKeyType::Ed25519: {
            pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
            if (!pctx) throw std::runtime_error("EVP_PKEY_CTX_new_id(ED25519) failed");
            if (EVP_PKEY_keygen_init(pctx) <= 0) {
                EVP_PKEY_CTX_free(pctx);
                throw std::runtime_error("Ed25519 keygen setup failed: " + drain_openssl_errors_joined());
            }
            break;
        }
    }

    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(pctx, &raw) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        throw std::runtime_error("EVP_PKEY_keygen failed: " + drain_openssl_errors_joined());
    }
    EVP_PKEY_CTX_free(pctx);
    return EvpPkeyPtr(raw, &EVP_PKEY_free);
}

const EVP_MD* signing_md_for_key(PkiKeyType kt) {
    switch (kt) {
        case PkiKeyType::Ed25519:
            return nullptr;
        case PkiKeyType::ECDSA_P384:
            return EVP_sha384();
        default:
            return EVP_sha256();
    }
}

void add_ext(X509* cert, X509* issuer, int nid, const char* value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer ? issuer : cert, cert, nullptr, nullptr, 0);
    X509ExtPtr ext(X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), &X509_EXTENSION_free);
    if (!ext) {
        throw std::runtime_error("X509V3_EXT_conf_nid failed for nid=" + std::to_string(nid) +
                                 " val=" + value + ": " + drain_openssl_errors_joined());
    }
    if (X509_add_ext(cert, ext.get(), -1) != 1) {
        throw std::runtime_error("X509_add_ext failed: " + drain_openssl_errors_joined());
    }
}

std::string x509_to_pem(X509* cert) {
    BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free_all);
    if (!bio || PEM_write_bio_X509(bio.get(), cert) != 1) {
        throw std::runtime_error("PEM_write_bio_X509 failed");
    }
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio.get(), &mem);
    return std::string(mem->data, mem->length);
}

std::string pkey_to_pem(EVP_PKEY* pkey) {
    BioPtr bio(BIO_new(BIO_s_mem()), &BIO_free_all);
    if (!bio || PEM_write_bio_PrivateKey(bio.get(), pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        throw std::runtime_error("PEM_write_bio_PrivateKey failed");
    }
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio.get(), &mem);
    return std::string(mem->data, mem->length);
}

void set_random_serial(X509* cert) {
    uint64_t ser = 1;
    RAND_bytes(reinterpret_cast<unsigned char*>(&ser), sizeof(ser));
    ser &= 0x7FFFFFFFFFFFFFFFULL;
    if (ser == 0) ser = 1;
    ASN1_INTEGER* ai = X509_get_serialNumber(cert);
    ASN1_INTEGER_set_uint64(ai, ser);
}

X509Ptr create_ca_cert(EVP_PKEY* ca_key, PkiKeyType kt, int days) {
    X509Ptr ca(X509_new(), &X509_free);
    if (!ca) throw std::runtime_error("X509_new failed");
    X509_set_version(ca.get(), 2);
    set_random_serial(ca.get());
    X509_gmtime_adj(X509_get_notBefore(ca.get()), -300);
    X509_gmtime_adj(X509_get_notAfter(ca.get()), static_cast<long>(days) * 86400L);
    X509_set_pubkey(ca.get(), ca_key);

    X509_NAME* subj = X509_get_subject_name(ca.get());
    X509_NAME_add_entry_by_txt(subj, "O", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("TLSGen Ephemeral"), -1, -1, 0);
    X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("TLSGen Ephemeral CA"), -1, -1, 0);
    X509_set_issuer_name(ca.get(), subj);

    add_ext(ca.get(), ca.get(), NID_basic_constraints, "critical,CA:TRUE");
    add_ext(ca.get(), ca.get(), NID_key_usage, "critical,keyCertSign,cRLSign,digitalSignature");
    add_ext(ca.get(), ca.get(), NID_subject_key_identifier, "hash");

    if (X509_sign(ca.get(), ca_key, signing_md_for_key(kt)) <= 0) {
        throw std::runtime_error("X509_sign(CA) failed: " + drain_openssl_errors_joined());
    }
    return ca;
}

X509Ptr create_leaf_cert(const std::string& cn,
                         EVP_PKEY* leaf_key,
                         X509* ca_cert,
                         EVP_PKEY* ca_key,
                         PkiKeyType kt,
                         bool is_server,
                         const std::string& san_str,
                         int days) {
    X509Ptr cert(X509_new(), &X509_free);
    if (!cert) throw std::runtime_error("X509_new failed");
    X509_set_version(cert.get(), 2);
    set_random_serial(cert.get());
    X509_gmtime_adj(X509_get_notBefore(cert.get()), -300);
    X509_gmtime_adj(X509_get_notAfter(cert.get()), static_cast<long>(days) * 86400L);
    X509_set_pubkey(cert.get(), leaf_key);

    X509_NAME* subj = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(subj, "O", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("TLSGen Ephemeral"), -1, -1, 0);
    X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
    X509_set_issuer_name(cert.get(), X509_get_subject_name(ca_cert));

    add_ext(cert.get(), ca_cert, NID_basic_constraints, "critical,CA:FALSE");
    add_ext(cert.get(), ca_cert, NID_key_usage, "critical,digitalSignature,keyEncipherment");
    add_ext(cert.get(), ca_cert, NID_ext_key_usage, is_server ? "serverAuth" : "clientAuth");
    add_ext(cert.get(), ca_cert, NID_subject_key_identifier, "hash");
    add_ext(cert.get(), ca_cert, NID_authority_key_identifier, "keyid:always");

    if (is_server && !san_str.empty()) {
        add_ext(cert.get(), ca_cert, NID_subject_alt_name, san_str.c_str());
    }

    if (X509_sign(cert.get(), ca_key, signing_md_for_key(kt)) <= 0) {
        throw std::runtime_error("X509_sign(leaf) failed: " + drain_openssl_errors_joined());
    }
    return cert;
}

std::string build_ocsp_response_b64(X509* server_cert, X509* ca_cert, EVP_PKEY* ca_key, PkiKeyType kt, int days) {
    OcspBasicPtr basic(OCSP_BASICRESP_new(), &OCSP_BASICRESP_free);
    if (!basic) throw std::runtime_error("OCSP_BASICRESP_new failed");

    OcspCertIdPtr cid(OCSP_cert_to_id(EVP_sha1(), server_cert, ca_cert), &OCSP_CERTID_free);
    if (!cid) throw std::runtime_error("OCSP_cert_to_id failed: " + drain_openssl_errors_joined());

    Asn1TimePtr thisupd(X509_gmtime_adj(nullptr, -300), &ASN1_TIME_free);
    Asn1TimePtr nextupd(X509_gmtime_adj(nullptr, static_cast<long>(days) * 86400L), &ASN1_TIME_free);

    if (!OCSP_basic_add1_status(basic.get(), cid.get(), V_OCSP_CERTSTATUS_GOOD, 0, nullptr, thisupd.get(), nextupd.get())) {
        throw std::runtime_error("OCSP_basic_add1_status failed: " + drain_openssl_errors_joined());
    }

    if (OCSP_basic_sign(basic.get(), ca_cert, ca_key, signing_md_for_key(kt), nullptr, 0) != 1) {
        throw std::runtime_error("OCSP_basic_sign failed: " + drain_openssl_errors_joined());
    }

    OcspRespPtr resp(OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic.get()), &OCSP_RESPONSE_free);
    if (!resp) throw std::runtime_error("OCSP_response_create failed");

    int der_len = i2d_OCSP_RESPONSE(resp.get(), nullptr);
    if (der_len <= 0) throw std::runtime_error("i2d_OCSP_RESPONSE length failed");

    std::vector<uint8_t> der(static_cast<size_t>(der_len));
    unsigned char* p = der.data();
    if (i2d_OCSP_RESPONSE(resp.get(), &p) != der_len) {
        throw std::runtime_error("i2d_OCSP_RESPONSE encode failed");
    }

    return base64_encode(der.data(), der.size());
}

} // namespace

std::string base64_encode(const uint8_t* data, size_t len) {
    if (len == 0) return {};
    BioPtr b64(BIO_new(BIO_f_base64()), &BIO_free_all);
    BIO_set_flags(b64.get(), BIO_FLAGS_BASE64_NO_NL);
    BIO* mem = BIO_new(BIO_s_mem());
    BIO_push(b64.get(), mem);
    BIO_write(b64.get(), data, static_cast<int>(len));
    BIO_flush(b64.get());
    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(b64.get(), &bptr);
    return std::string(bptr->data, bptr->length);
}

std::vector<uint8_t> base64_decode(const std::string& b64) {
    if (b64.empty()) return {};
    std::string clean;
    clean.reserve(b64.size());
    for (char c : b64) {
        if (!std::isspace(static_cast<unsigned char>(c))) clean.push_back(c);
    }
    BioPtr bmem(BIO_new_mem_buf(clean.data(), static_cast<int>(clean.size())), &BIO_free_all);
    BIO* b64f = BIO_new(BIO_f_base64());
    BIO_set_flags(b64f, BIO_FLAGS_BASE64_NO_NL);
    BIO* chain = BIO_push(b64f, bmem.release());
    BioPtr guard(chain, &BIO_free_all);

    std::vector<uint8_t> out(clean.size());
    int decoded = BIO_read(chain, out.data(), static_cast<int>(out.size()));
    if (decoded < 0) return {};
    out.resize(static_cast<size_t>(decoded));
    return out;
}

PkiKeyType parse_pki_key_type(const std::string& s) {
    std::string up = s;
    for (char& c : up) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    if (up == "RSA-2048" || up == "RSA2048") return PkiKeyType::RSA2048;
    if (up == "RSA-4096" || up == "RSA4096") return PkiKeyType::RSA4096;
    if (up == "ECDSA-P256" || up == "ECDSA_P256" || up == "P-256" || up == "P256") return PkiKeyType::ECDSA_P256;
    if (up == "ECDSA-P384" || up == "ECDSA_P384" || up == "P-384" || up == "P384") return PkiKeyType::ECDSA_P384;
    if (up == "ED25519") return PkiKeyType::Ed25519;
    throw std::invalid_argument("Unsupported PKI key_type: " + s);
}

std::string pki_key_type_to_string(PkiKeyType kt) {
    switch (kt) {
        case PkiKeyType::RSA2048: return "RSA-2048";
        case PkiKeyType::RSA4096: return "RSA-4096";
        case PkiKeyType::ECDSA_P256: return "ECDSA-P256";
        case PkiKeyType::ECDSA_P384: return "ECDSA-P384";
        case PkiKeyType::Ed25519: return "Ed25519";
    }
    return "ECDSA-P256";
}

PkiBundle generate_ephemeral_pki(const PkiRequest& req) {
    EvpPkeyPtr ca_key = generate_key(req.key_type);
    EvpPkeyPtr srv_key = generate_key(req.key_type);

    X509Ptr ca_cert = create_ca_cert(ca_key.get(), req.key_type, req.validity_days);

    // Build SAN string
    std::set<std::string> dns_set;
    for (const auto& d : req.san_dns) {
        if (!d.empty() && d.find('{') == std::string::npos) dns_set.insert(d);
    }
    if (dns_set.empty()) {
        dns_set.insert("tls.lab.local");
        dns_set.insert("localhost");
    }
    std::set<std::string> ip_set;
    for (const auto& ip : req.san_ips) {
        uint32_t dummy = 0;
        if (!ip.empty() && parse_ipv4(ip, dummy)) ip_set.insert(ip);
    }

    std::string san_str;
    for (const auto& d : dns_set) {
        if (!san_str.empty()) san_str += ",";
        san_str += "DNS:" + d;
    }
    for (const auto& ip : ip_set) {
        if (!san_str.empty()) san_str += ",";
        san_str += "IP:" + ip;
    }

    std::string server_cn = *dns_set.begin();
    X509Ptr srv_cert = create_leaf_cert(server_cn, srv_key.get(), ca_cert.get(), ca_key.get(),
                                        req.key_type, true, san_str, req.validity_days);

    PkiBundle bundle;
    bundle.key_type = pki_key_type_to_string(req.key_type);
    bundle.ca_pem = x509_to_pem(ca_cert.get());
    bundle.server_cert_pem = x509_to_pem(srv_cert.get());
    bundle.server_key_pem = pkey_to_pem(srv_key.get());

    if (req.generate_client_cert) {
        EvpPkeyPtr cli_key = generate_key(req.key_type);
        X509Ptr cli_cert = create_leaf_cert("tlsgen-client", cli_key.get(), ca_cert.get(), ca_key.get(),
                                            req.key_type, false, "", req.validity_days);
        bundle.client_cert_pem = x509_to_pem(cli_cert.get());
        bundle.client_key_pem = pkey_to_pem(cli_key.get());
    }

    if (req.generate_ocsp_response) {
        bundle.ocsp_response_b64 = build_ocsp_response_b64(srv_cert.get(), ca_cert.get(), ca_key.get(),
                                                           req.key_type, req.validity_days);
    }

    return bundle;
}

PkiRequest pki_request_from_config(const JsonValue& config) {
    PkiRequest req;
    const auto& tls = config.get("tls");
    const auto& pki = tls.get("pki");
    if (pki.contains("key_type") && pki.get("key_type").is_string()) {
        req.key_type = parse_pki_key_type(pki.get("key_type").as_string());
    }

    const auto& sni = tls.get("sni");
    if (sni.is_object()) {
        std::string val = sni.get("value").as_string_or("");
        if (!val.empty()) req.san_dns.push_back(val);
        if (sni.get("list").is_array()) {
            for (const auto& item : sni.get("list").as_array()) {
                if (item.is_string() && !item.as_string().empty()) {
                    req.san_dns.push_back(item.as_string());
                }
            }
        }
    }

    const auto& net = config.get("network");
    std::string srv_cidr = net.get("server_cidr").as_string_or("");
    if (!srv_cidr.empty()) {
        try {
            CidrBlock blk = CidrBlock::parse(srv_cidr);
            uint64_t limit = std::min<uint64_t>(blk.count, 64);
            for (uint64_t i = 0; i < limit; ++i) {
                req.san_ips.push_back(format_ipv4(blk.at(i)));
            }
        } catch (...) {
        }
    }

    return req;
}

JsonValue PkiBundle::to_json() const {
    JsonValue obj = JsonValue::object();
    obj["key_type"] = key_type;
    obj["ca_pem"] = ca_pem;
    obj["server_cert_pem"] = server_cert_pem;
    obj["server_key_pem"] = server_key_pem;
    obj["client_cert_pem"] = client_cert_pem;
    obj["client_key_pem"] = client_key_pem;
    obj["ocsp_response_b64"] = ocsp_response_b64;
    return obj;
}

} // namespace tlsgen
