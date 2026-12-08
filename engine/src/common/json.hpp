#pragma once

#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace tlsgen {

class JsonValue;
using JsonArray = std::vector<JsonValue>;
using JsonObject = std::map<std::string, JsonValue>;

class JsonParseError : public std::runtime_error {
public:
    explicit JsonParseError(const std::string& msg) : std::runtime_error(msg) {}
};

class JsonValue {
public:
    enum class Type { Null, Bool, Int, Double, String, Array, Object };

    using Storage = std::variant<std::nullptr_t, bool, int64_t, double, std::string, JsonArray, JsonObject>;

    JsonValue() : data_(nullptr) {}
    JsonValue(std::nullptr_t) : data_(nullptr) {}
    JsonValue(bool b) : data_(b) {}
    JsonValue(int i) : data_(static_cast<int64_t>(i)) {}
    JsonValue(int64_t i) : data_(i) {}
    JsonValue(uint64_t u) : data_(u <= static_cast<uint64_t>(INT64_MAX) ? Storage(static_cast<int64_t>(u)) : Storage(static_cast<double>(u))) {}
    JsonValue(double d) : data_(d) {}
    JsonValue(const char* s) : data_(std::string(s ? s : "")) {}
    JsonValue(std::string s) : data_(std::move(s)) {}
    JsonValue(std::string_view sv) : data_(std::string(sv)) {}
    JsonValue(JsonArray arr) : data_(std::move(arr)) {}
    JsonValue(JsonObject obj) : data_(std::move(obj)) {}

    static JsonValue array() { return JsonValue(JsonArray{}); }
    static JsonValue object() { return JsonValue(JsonObject{}); }

    Type type() const noexcept {
        if (std::holds_alternative<std::nullptr_t>(data_)) return Type::Null;
        if (std::holds_alternative<bool>(data_)) return Type::Bool;
        if (std::holds_alternative<int64_t>(data_)) return Type::Int;
        if (std::holds_alternative<double>(data_)) return Type::Double;
        if (std::holds_alternative<std::string>(data_)) return Type::String;
        if (std::holds_alternative<JsonArray>(data_)) return Type::Array;
        return Type::Object;
    }

    bool is_null() const noexcept { return std::holds_alternative<std::nullptr_t>(data_); }
    bool is_bool() const noexcept { return std::holds_alternative<bool>(data_); }
    bool is_int() const noexcept { return std::holds_alternative<int64_t>(data_); }
    bool is_double() const noexcept { return std::holds_alternative<double>(data_); }
    bool is_number() const noexcept { return is_int() || is_double(); }
    bool is_string() const noexcept { return std::holds_alternative<std::string>(data_); }
    bool is_array() const noexcept { return std::holds_alternative<JsonArray>(data_); }
    bool is_object() const noexcept { return std::holds_alternative<JsonObject>(data_); }

    bool as_bool(bool def = false) const noexcept {
        if (auto* p = std::get_if<bool>(&data_)) return *p;
        return def;
    }

    int64_t as_int(int64_t def = 0) const noexcept {
        if (auto* p = std::get_if<int64_t>(&data_)) return *p;
        if (auto* p = std::get_if<double>(&data_)) return static_cast<int64_t>(*p);
        return def;
    }

    uint64_t as_uint(uint64_t def = 0) const noexcept {
        if (auto* p = std::get_if<int64_t>(&data_)) return *p >= 0 ? static_cast<uint64_t>(*p) : def;
        if (auto* p = std::get_if<double>(&data_)) return *p >= 0.0 ? static_cast<uint64_t>(*p) : def;
        return def;
    }

    double as_double(double def = 0.0) const noexcept {
        if (auto* p = std::get_if<double>(&data_)) return *p;
        if (auto* p = std::get_if<int64_t>(&data_)) return static_cast<double>(*p);
        return def;
    }

    const std::string& as_string() const {
        static const std::string empty;
        if (auto* p = std::get_if<std::string>(&data_)) return *p;
        return empty;
    }

    std::string as_string_or(const std::string& def) const {
        if (auto* p = std::get_if<std::string>(&data_)) return *p;
        return def;
    }

    const JsonArray& as_array() const {
        static const JsonArray empty;
        if (auto* p = std::get_if<JsonArray>(&data_)) return *p;
        return empty;
    }

    JsonArray& as_array_mut() {
        if (!is_array()) data_ = JsonArray{};
        return std::get<JsonArray>(data_);
    }

    const JsonObject& as_object() const {
        static const JsonObject empty;
        if (auto* p = std::get_if<JsonObject>(&data_)) return *p;
        return empty;
    }

    JsonObject& as_object_mut() {
        if (!is_object()) data_ = JsonObject{};
        return std::get<JsonObject>(data_);
    }

    bool contains(const std::string& key) const {
        if (auto* p = std::get_if<JsonObject>(&data_)) {
            return p->find(key) != p->end();
        }
        return false;
    }

    const JsonValue& get(const std::string& key) const {
        static const JsonValue null_val;
        if (auto* p = std::get_if<JsonObject>(&data_)) {
            auto it = p->find(key);
            if (it != p->end()) return it->second;
        }
        return null_val;
    }

    JsonValue& operator[](const std::string& key) {
        return as_object_mut()[key];
    }

    void push_back(JsonValue v) {
        as_array_mut().push_back(std::move(v));
    }

    std::string dump(int indent = -1) const {
        std::string out;
        out.reserve(128);
        dump_impl(out, indent, 0);
        return out;
    }

    static JsonValue parse(std::string_view input) {
        Parser p(input);
        JsonValue val = p.parse_value(0);
        p.skip_ws();
        if (!p.eof()) {
            throw JsonParseError("Unexpected trailing characters at offset " + std::to_string(p.pos()));
        }
        return val;
    }

private:
    Storage data_;

    static void append_escaped_string(std::string& out, const std::string& s) {
        out.push_back('"');
        for (unsigned char c : s) {
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20) {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                        out += buf;
                    } else {
                        out.push_back(static_cast<char>(c));
                    }
                    break;
            }
        }
        out.push_back('"');
    }

    void dump_impl(std::string& out, int indent, int depth) const {
        switch (type()) {
            case Type::Null:
                out += "null";
                break;
            case Type::Bool:
                out += std::get<bool>(data_) ? "true" : "false";
                break;
            case Type::Int:
                out += std::to_string(std::get<int64_t>(data_));
                break;
            case Type::Double: {
                double d = std::get<double>(data_);
                if (!std::isfinite(d)) {
                    out += "null";
                } else {
                    std::ostringstream oss;
                    oss << std::setprecision(15) << d;
                    std::string s = oss.str();
                    out += s;
                }
                break;
            }
            case Type::String:
                append_escaped_string(out, std::get<std::string>(data_));
                break;
            case Type::Array: {
                const auto& arr = std::get<JsonArray>(data_);
                if (arr.empty()) {
                    out += "[]";
                    break;
                }
                out.push_back('[');
                for (size_t i = 0; i < arr.size(); ++i) {
                    if (i > 0) out.push_back(',');
                    if (indent >= 0) {
                        out.push_back('\n');
                        out.append(static_cast<size_t>((depth + 1) * indent), ' ');
                    }
                    arr[i].dump_impl(out, indent, depth + 1);
                }
                if (indent >= 0) {
                    out.push_back('\n');
                    out.append(static_cast<size_t>(depth * indent), ' ');
                }
                out.push_back(']');
                break;
            }
            case Type::Object: {
                const auto& obj = std::get<JsonObject>(data_);
                if (obj.empty()) {
                    out += "{}";
                    break;
                }
                out.push_back('{');
                size_t idx = 0;
                for (const auto& [k, v] : obj) {
                    if (idx++ > 0) out.push_back(',');
                    if (indent >= 0) {
                        out.push_back('\n');
                        out.append(static_cast<size_t>((depth + 1) * indent), ' ');
                    }
                    append_escaped_string(out, k);
                    out.push_back(':');
                    if (indent >= 0) out.push_back(' ');
                    v.dump_impl(out, indent, depth + 1);
                }
                if (indent >= 0) {
                    out.push_back('\n');
                    out.append(static_cast<size_t>(depth * indent), ' ');
                }
                out.push_back('}');
                break;
            }
        }
    }

    class Parser {
    public:
        explicit Parser(std::string_view sv) : sv_(sv), pos_(0) {}

        size_t pos() const noexcept { return pos_; }
        bool eof() const noexcept { return pos_ >= sv_.size(); }

        void skip_ws() noexcept {
            while (pos_ < sv_.size()) {
                char c = sv_[pos_];
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    ++pos_;
                } else {
                    break;
                }
            }
        }

        JsonValue parse_value(int depth) {
            if (depth > 256) {
                throw JsonParseError("Maximum JSON nesting depth exceeded");
            }
            skip_ws();
            if (eof()) {
                throw JsonParseError("Unexpected end of JSON input");
            }
            char c = sv_[pos_];
            if (c == 'n') return parse_null();
            if (c == 't' || c == 'f') return parse_bool();
            if (c == '"') return JsonValue(parse_string());
            if (c == '[') return parse_array(depth);
            if (c == '{') return parse_object(depth);
            if (c == '-' || (c >= '0' && c <= '9')) return parse_number();
            throw JsonParseError(std::string("Unexpected character '") + c + "' at offset " + std::to_string(pos_));
        }

    private:
        std::string_view sv_;
        size_t pos_;

        char peek() const {
            if (eof()) throw JsonParseError("Unexpected end of JSON input");
            return sv_[pos_];
        }

        char next() {
            if (eof()) throw JsonParseError("Unexpected end of JSON input");
            return sv_[pos_++];
        }

        void expect_literal(std::string_view lit) {
            if (sv_.substr(pos_, lit.size()) != lit) {
                throw JsonParseError("Invalid literal at offset " + std::to_string(pos_));
            }
            pos_ += lit.size();
        }

        JsonValue parse_null() {
            expect_literal("null");
            return JsonValue(nullptr);
        }

        JsonValue parse_bool() {
            if (sv_[pos_] == 't') {
                expect_literal("true");
                return JsonValue(true);
            }
            expect_literal("false");
            return JsonValue(false);
        }

        uint32_t parse_hex4() {
            if (pos_ + 4 > sv_.size()) {
                throw JsonParseError("Incomplete \\u escape at offset " + std::to_string(pos_));
            }
            uint32_t code = 0;
            for (int i = 0; i < 4; ++i) {
                char c = sv_[pos_++];
                code <<= 4;
                if (c >= '0' && c <= '9') code |= static_cast<uint32_t>(c - '0');
                else if (c >= 'a' && c <= 'f') code |= static_cast<uint32_t>(10 + c - 'a');
                else if (c >= 'A' && c <= 'F') code |= static_cast<uint32_t>(10 + c - 'A');
                else throw JsonParseError("Invalid hex digit in \\u escape at offset " + std::to_string(pos_ - 1));
            }
            return code;
        }

        static void append_utf8(std::string& out, uint32_t cp) {
            if (cp <= 0x7F) {
                out.push_back(static_cast<char>(cp));
            } else if (cp <= 0x7FF) {
                out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else if (cp <= 0xFFFF) {
                out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else {
                out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            }
        }

        std::string parse_string() {
            if (next() != '"') {
                throw JsonParseError("Expected '\"' at offset " + std::to_string(pos_ - 1));
            }
            std::string out;
            while (!eof()) {
                unsigned char c = static_cast<unsigned char>(next());
                if (c == '"') {
                    return out;
                }
                if (c < 0x20) {
                    throw JsonParseError("Unescaped control character in JSON string at offset " + std::to_string(pos_ - 1));
                }
                if (c == '\\') {
                    if (eof()) throw JsonParseError("Unterminated escape in string");
                    char esc = next();
                    switch (esc) {
                        case '"': out.push_back('"'); break;
                        case '\\': out.push_back('\\'); break;
                        case '/': out.push_back('/'); break;
                        case 'b': out.push_back('\b'); break;
                        case 'f': out.push_back('\f'); break;
                        case 'n': out.push_back('\n'); break;
                        case 'r': out.push_back('\r'); break;
                        case 't': out.push_back('\t'); break;
                        case 'u': {
                            uint32_t cp = parse_hex4();
                            if (cp >= 0xD800 && cp <= 0xDBFF) {
                                if (pos_ + 2 <= sv_.size() && sv_[pos_] == '\\' && sv_[pos_ + 1] == 'u') {
                                    pos_ += 2;
                                    uint32_t low = parse_hex4();
                                    if (low >= 0xDC00 && low <= 0xDFFF) {
                                        cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                                    } else {
                                        throw JsonParseError("Invalid UTF-16 low surrogate at offset " + std::to_string(pos_));
                                    }
                                } else {
                                    throw JsonParseError("Unpaired UTF-16 high surrogate at offset " + std::to_string(pos_));
                                }
                            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                                throw JsonParseError("Unexpected UTF-16 low surrogate at offset " + std::to_string(pos_));
                            }
                            append_utf8(out, cp);
                            break;
                        }
                        default:
                            throw JsonParseError(std::string("Invalid escape sequence \\") + esc);
                    }
                } else {
                    out.push_back(static_cast<char>(c));
                }
            }
            throw JsonParseError("Unterminated JSON string");
        }

        JsonValue parse_number() {
            size_t start = pos_;
            if (sv_[pos_] == '-') {
                ++pos_;
                if (eof()) throw JsonParseError("Invalid number after '-'");
            }
            if (sv_[pos_] == '0') {
                ++pos_;
                if (!eof() && sv_[pos_] >= '0' && sv_[pos_] <= '9') {
                    throw JsonParseError("Leading zeros are not allowed in JSON numbers");
                }
            } else if (sv_[pos_] >= '1' && sv_[pos_] <= '9') {
                while (!eof() && sv_[pos_] >= '0' && sv_[pos_] <= '9') ++pos_;
            } else {
                throw JsonParseError("Invalid number at offset " + std::to_string(pos_));
            }

            bool is_float = false;
            if (!eof() && sv_[pos_] == '.') {
                is_float = true;
                ++pos_;
                if (eof() || sv_[pos_] < '0' || sv_[pos_] > '9') {
                    throw JsonParseError("Invalid decimal fraction at offset " + std::to_string(pos_));
                }
                while (!eof() && sv_[pos_] >= '0' && sv_[pos_] <= '9') ++pos_;
            }
            if (!eof() && (sv_[pos_] == 'e' || sv_[pos_] == 'E')) {
                is_float = true;
                ++pos_;
                if (!eof() && (sv_[pos_] == '+' || sv_[pos_] == '-')) ++pos_;
                if (eof() || sv_[pos_] < '0' || sv_[pos_] > '9') {
                    throw JsonParseError("Invalid exponent at offset " + std::to_string(pos_));
                }
                while (!eof() && sv_[pos_] >= '0' && sv_[pos_] <= '9') ++pos_;
            }

            std::string num_str(sv_.substr(start, pos_ - start));
            if (!is_float) {
                errno = 0;
                char* endp = nullptr;
                long long val = std::strtoll(num_str.c_str(), &endp, 10);
                if (errno == 0 && endp == num_str.c_str() + num_str.size()) {
                    return JsonValue(static_cast<int64_t>(val));
                }
            }
            errno = 0;
            char* endp = nullptr;
            double d = std::strtod(num_str.c_str(), &endp);
            if (errno == ERANGE || endp != num_str.c_str() + num_str.size() || !std::isfinite(d)) {
                throw JsonParseError("Number out of range: " + num_str);
            }
            return JsonValue(d);
        }

        JsonValue parse_array(int depth) {
            next(); // '['
            JsonArray arr;
            skip_ws();
            if (!eof() && peek() == ']') {
                next();
                return JsonValue(std::move(arr));
            }
            while (true) {
                arr.push_back(parse_value(depth + 1));
                skip_ws();
                char c = next();
                if (c == ']') break;
                if (c != ',') {
                    throw JsonParseError("Expected ',' or ']' in array at offset " + std::to_string(pos_ - 1));
                }
            }
            return JsonValue(std::move(arr));
        }

        JsonValue parse_object(int depth) {
            next(); // '{'
            JsonObject obj;
            skip_ws();
            if (!eof() && peek() == '}') {
                next();
                return JsonValue(std::move(obj));
            }
            while (true) {
                skip_ws();
                if (eof() || peek() != '"') {
                    throw JsonParseError("Expected string key in object at offset " + std::to_string(pos_));
                }
                std::string key = parse_string();
                skip_ws();
                if (next() != ':') {
                    throw JsonParseError("Expected ':' after object key at offset " + std::to_string(pos_ - 1));
                }
                obj[std::move(key)] = parse_value(depth + 1);
                skip_ws();
                char c = next();
                if (c == '}') break;
                if (c != ',') {
                    throw JsonParseError("Expected ',' or '}' in object at offset " + std::to_string(pos_ - 1));
                }
            }
            return JsonValue(std::move(obj));
        }
    };
};

} // namespace tlsgen
