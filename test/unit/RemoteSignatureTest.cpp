#include <PdfTest.h>

#include <podofo/main/PdfRemoteSignDocumentSession.h>
#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <cstring>
#include <fstream>
#include <iterator>
#include <optional>
#include <memory>

using namespace PoDoFo;

namespace {

std::string Encode(const unsigned char* bytes, int size)
{
    std::string result(4 * ((size + 2) / 3) + 1, '\0');
    const int written = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(result.data()), bytes, size);
    REQUIRE(written == static_cast<int>(result.size() - 1));
    result.resize(written);
    return result;
}

using KeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

KeyPtr MakeKey(int bits)
{
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(
        EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), EVP_PKEY_CTX_free);
    REQUIRE(context.get() != nullptr);
    REQUIRE(EVP_PKEY_keygen_init(context.get()) == 1);
    REQUIRE(EVP_PKEY_CTX_set_rsa_keygen_bits(context.get(), bits) == 1);
    EVP_PKEY* generated = nullptr;
    const int keygen = EVP_PKEY_keygen(context.get(), &generated);
    KeyPtr key(generated, EVP_PKEY_free);
    REQUIRE(keygen == 1);
    return key;
}

std::string MakeCertificate(EVP_PKEY* key, bool trailingByte = false)
{
    std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
    REQUIRE(cert.get() != nullptr);
    REQUIRE(X509_set_version(cert.get(), 2) == 1);
    REQUIRE(ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) == 1);
    REQUIRE(X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0) != nullptr);
    REQUIRE(X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) != nullptr);
    auto* name = X509_get_subject_name(cert.get());
    REQUIRE(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>("PoDoFo test"), -1, -1, 0) == 1);
    REQUIRE(X509_set_issuer_name(cert.get(), name) == 1);
    REQUIRE(X509_set_pubkey(cert.get(), key) == 1);
    REQUIRE(X509_sign(cert.get(), key, EVP_sha256()) > 0);

    const int length = i2d_X509(cert.get(), nullptr);
    REQUIRE(length > 0);
    std::vector<unsigned char> der(length);
    auto* cursor = der.data();
    REQUIRE(i2d_X509(cert.get(), &cursor) == length);
    if (trailingByte)
        der.push_back(0);
    return Encode(der.data(), static_cast<int>(der.size()));
}

void CheckEmbeddedSignature(const std::string& path, const std::vector<unsigned char>& expected,
    std::optional<bool> shouldVerify = std::nullopt)
{
    PdfMemDocument doc;
    doc.Load(path);
    auto& widget = dynamic_cast<PdfAnnotationWidget&>(
        doc.GetPages().GetPageAt(0).GetAnnotations().GetAnnotAt(0));
    const auto& value = widget.GetField().GetDictionary().MustFindKey("V");
    const auto contents = value.GetDictionary().MustFindKey("Contents").GetString().GetRawData();
    const auto* der = reinterpret_cast<const unsigned char*>(contents.data());
    std::unique_ptr<CMS_ContentInfo, decltype(&CMS_ContentInfo_free)> cms(
        d2i_CMS_ContentInfo(nullptr, &der, static_cast<long>(contents.size())),
        CMS_ContentInfo_free);
    REQUIRE(cms.get() != nullptr);
    auto* signers = CMS_get0_SignerInfos(cms.get());
    REQUIRE(sk_CMS_SignerInfo_num(signers) == 1);
    const auto* actual = CMS_SignerInfo_get0_signature(sk_CMS_SignerInfo_value(signers, 0));
    REQUIRE(actual != nullptr);
    REQUIRE(ASN1_STRING_length(actual) == static_cast<int>(expected.size()));
    REQUIRE(std::memcmp(ASN1_STRING_get0_data(actual), expected.data(), expected.size()) == 0);
    if (!shouldVerify.has_value())
        return;

    const auto& ranges = value.GetDictionary().MustFindKey("ByteRange").GetArray();
    REQUIRE(ranges.GetSize() == 4);
    std::ifstream pdf(path, std::ios::binary);
    REQUIRE(pdf.is_open());
    const std::string bytes{std::istreambuf_iterator<char>(pdf), std::istreambuf_iterator<char>()};
    std::string detached;
    for (unsigned i = 0; i < ranges.GetSize(); i += 2) {
        const auto offset = ranges[i].GetNumber();
        const auto length = ranges[i + 1].GetNumber();
        REQUIRE(offset >= 0);
        REQUIRE(length >= 0);
        REQUIRE(static_cast<size_t>(offset) <= bytes.size());
        REQUIRE(static_cast<size_t>(length) <= bytes.size() - static_cast<size_t>(offset));
        detached.append(bytes, static_cast<size_t>(offset), static_cast<size_t>(length));
    }
    std::unique_ptr<BIO, decltype(&BIO_free)> data(
        BIO_new_mem_buf(detached.data(), static_cast<int>(detached.size())), BIO_free);
    REQUIRE(data.get() != nullptr);
    // The fixture's certificate is self-signed. OpenSSL still verifies the content and signature.
    const int verified = CMS_verify(cms.get(), nullptr, nullptr, data.get(), nullptr,
        CMS_BINARY | CMS_NO_SIGNER_CERT_VERIFY);
    ERR_clear_error();
    REQUIRE(verified == (*shouldVerify ? 1 : 0));
}

std::vector<unsigned char> SignDigest(EVP_PKEY* key, const std::string& urlEncodedDigest)
{
    // beginSigning returns percent-encoded Base64.
    std::string encodedDigest;
    for (size_t i = 0; i < urlEncodedDigest.size(); ++i) {
        if (urlEncodedDigest[i] != '%') {
            encodedDigest.push_back(urlEncodedDigest[i]);
            continue;
        }

        REQUIRE(i + 2 < urlEncodedDigest.size());
        const auto hex = urlEncodedDigest.substr(i + 1, 2);
        REQUIRE(hex.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos);
        encodedDigest.push_back(static_cast<char>(std::stoul(hex, nullptr, 16)));
        i += 2;
    }
    // SHA-256 produces 32 bytes, encoded as 44 Base64 characters with one '='.
    REQUIRE(encodedDigest.size() == 44);
    REQUIRE(encodedDigest.back() == '=');
    unsigned char digest[33]{};
    REQUIRE(EVP_DecodeBlock(digest,
        reinterpret_cast<const unsigned char*>(encodedDigest.data()), 44) == 33);

    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(
        EVP_PKEY_CTX_new(key, nullptr), EVP_PKEY_CTX_free);
    REQUIRE(context.get() != nullptr);
    REQUIRE(EVP_PKEY_sign_init(context.get()) == 1);
    REQUIRE(EVP_PKEY_CTX_set_rsa_padding(context.get(), RSA_PKCS1_PADDING) == 1);
    REQUIRE(EVP_PKEY_CTX_set_signature_md(context.get(), EVP_sha256()) == 1);
    size_t size = 0;
    REQUIRE(EVP_PKEY_sign(context.get(), nullptr, &size, digest, 32) == 1);
    REQUIRE(size == 256);
    std::vector<unsigned char> signature(size);
    REQUIRE(EVP_PKEY_sign(context.get(), signature.data(), &size, digest, 32) == 1);
    REQUIRE(size == signature.size());
    return signature;
}

} // namespace

TEST_CASE("Remote RSA signature bytes survive CMS embedding", "[remote-signature]")
{
    const int bits = GENERATE(1024, 2048, 3072, 4096);
    std::vector<unsigned char> signature(bits / 8);
    for (size_t i = 0; i < signature.size(); ++i)
        signature[i] = static_cast<unsigned char>((i * 31 + i / 256) & 0xff);

    const auto input = TestUtils::GetTestOutputFilePath("remote-rsa-input.pdf");
    const auto output = TestUtils::GetTestOutputFilePath("remote-rsa-output.pdf");
    PdfMemDocument doc;
    doc.GetPages().CreatePage(PdfPageSize::A4);
    doc.Save(input);
    {
        PdfRemoteSignDocumentSession session("ADES_B_B", "2.16.840.1.101.3.4.2.1",
            input, output, MakeCertificate(MakeKey(bits).get()), {}, std::nullopt, std::nullopt);
        REQUIRE_FALSE(session.beginSigning().empty());
        REQUIRE_NOTHROW(session.finishSigning(Encode(signature.data(), bits / 8), ""));
    }
    CheckEmbeddedSignature(output, signature);
}

TEST_CASE("Remote RSA signing rejects invalid signature input", "[remote-signature]")
{
    std::vector<unsigned char> shortSignature(255, 0xa5);
    const auto input = TestUtils::GetTestOutputFilePath("remote-rsa-invalid-input.pdf");
    const auto output = TestUtils::GetTestOutputFilePath("remote-rsa-invalid-output.pdf");
    PdfMemDocument doc;
    doc.GetPages().CreatePage(PdfPageSize::A4);
    doc.Save(input);
    PdfRemoteSignDocumentSession session("ADES_B_B", "2.16.840.1.101.3.4.2.1",
        input, output, MakeCertificate(MakeKey(2048).get()), {}, std::nullopt, std::nullopt);
    REQUIRE_FALSE(session.beginSigning().empty());

    SECTION("invalid alphabet")
        REQUIRE_THROWS_WITH(session.finishSigning("AA?=", ""), "Invalid Base64 signature characters");
    SECTION("interior padding")
        REQUIRE_THROWS_WITH(session.finishSigning("AA=A", ""), "Invalid Base64 signature characters");
    SECTION("nonzero padding bits")
        REQUIRE_THROWS_WITH(session.finishSigning("AB==", ""), "Invalid Base64 signature padding");
    SECTION("truncated Base64")
        REQUIRE_THROWS_WITH(session.finishSigning("AAA", ""), "Invalid Base64 signature length");
    SECTION("valid Base64 with too few RSA bytes")
        REQUIRE_THROWS_WITH(session.finishSigning(Encode(shortSignature.data(), 255), ""),
            "RSA signature length does not match signing certificate");
    SECTION("valid Base64 with too many RSA bytes") {
        std::vector<unsigned char> oversizedSignature(257, 0xa5);
        REQUIRE_THROWS_WITH(session.finishSigning(Encode(oversizedSignature.data(), 257), ""),
            "RSA signature length does not match signing certificate");
    }
    SECTION("empty")
        REQUIRE_THROWS_WITH(session.finishSigning("", ""), "Invalid Base64 signature length");
}

TEST_CASE("OpenSSL verifies a PDF signed over the remote signing digest", "[remote-signature]")
{
    const bool corrupt = GENERATE(false, true);
    const auto key = MakeKey(2048);
    const auto input = TestUtils::GetTestOutputFilePath("remote-rsa-verify-input.pdf");
    const auto output = TestUtils::GetTestOutputFilePath("remote-rsa-verify-output.pdf");
    PdfMemDocument doc;
    doc.GetPages().CreatePage(PdfPageSize::A4);
    doc.Save(input);
    std::vector<unsigned char> signature;
    {
        PdfRemoteSignDocumentSession session("ADES_B_B", "2.16.840.1.101.3.4.2.1",
            input, output, MakeCertificate(key.get()), {}, std::nullopt, std::nullopt);
        signature = SignDigest(key.get(), session.beginSigning());
        if (corrupt)
            signature.back() ^= 1;
        REQUIRE_NOTHROW(session.finishSigning(Encode(signature.data(), 256), ""));
    }
    CheckEmbeddedSignature(output, signature, !corrupt);
}

TEST_CASE("Remote signing rejects an invalid leaf certificate", "[remote-signature]")
{
    const auto input = TestUtils::GetTestOutputFilePath("remote-rsa-cert-input.pdf");
    const auto output = TestUtils::GetTestOutputFilePath("remote-rsa-cert-output.pdf");
    PdfMemDocument doc;
    doc.GetPages().CreatePage(PdfPageSize::A4);
    doc.Save(input);

    SECTION("malformed DER fails during preparation") {
        PdfRemoteSignDocumentSession session("ADES_B_B", "2.16.840.1.101.3.4.2.1",
            input, output, "AA==", {}, std::nullopt, std::nullopt);
        REQUIRE_THROWS_AS(session.beginSigning(), PdfError);
    }
    SECTION("valid DER with trailing data fails before CMS finalization") {
        const auto key = MakeKey(2048);
        PdfRemoteSignDocumentSession session("ADES_B_B", "2.16.840.1.101.3.4.2.1",
            input, output, MakeCertificate(key.get(), true), {}, std::nullopt, std::nullopt);
        const auto signature = SignDigest(key.get(), session.beginSigning());
        REQUIRE_THROWS_WITH(session.finishSigning(Encode(signature.data(), 256), ""),
            "Invalid signing certificate");
    }
}
