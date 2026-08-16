#include "CryptoCore.hpp"
#include <cryptopp/osrng.h>
#include <cryptopp/hkdf.h>
#include <cryptopp/sha.h>
#include <cryptopp/gcm.h>
#include <cryptopp/aes.h>
#include <cryptopp/filters.h>
#include <stdexcept>

namespace CryptoCore {
    CryptoResult encryptSymmetric(const std::vector<uint8_t>& message, const std::vector<uint8_t>& masterKey) {
        CryptoResult result;
        result.success = false;
        try {
            CryptoPP::AutoSeededRandomPool prng;
            std::vector<uint8_t> salt(16);
            prng.GenerateBlock(salt.data(), salt.size());

            std::vector<uint8_t> messageKey(32);
            CryptoPP::HKDF<CryptoPP::SHA256> hkdf;

            hkdf.DeriveKey(
                messageKey.data(), messageKey.size(),
                masterKey.data(), masterKey.size(),
                salt.data(), salt.size(),
                nullptr, 0
            );

            CryptoPP::GCM<CryptoPP::AES>::Encryption e;

            std::vector<uint8_t> nonce(16);
            prng.GenerateBlock(nonce.data(), nonce.size());

            e.SetKeyWithIV(messageKey.data(), messageKey.size(), nonce.data(), nonce.size());

            std::string cipherTextAndTag;

            CryptoPP::StringSource ss(message.data(), message.size(), true,
                new CryptoPP::AuthenticatedEncryptionFilter(e,
                    new CryptoPP::StringSink(cipherTextAndTag)
                )
            );

            size_t tagSize = 16;
            if (cipherTextAndTag.size() < tagSize) {
                throw std::runtime_error("Ciphertext generated is too small to contain MAC.");
            }

            size_t cipherTextSize = cipherTextAndTag.size() - tagSize;

            std::string cipherText = cipherTextAndTag.substr(0, cipherTextSize);
            std::string tag = cipherTextAndTag.substr(cipherTextSize, tagSize);

            uint16_t lenNonce = static_cast<uint16_t>(nonce.size());
            uint16_t lenTag = static_cast<uint16_t>(tag.size());

            std::vector<uint8_t> header(4);
            header[0] = (lenNonce >> 8) & 0xFF;
            header[1] = lenNonce & 0xFF;
            header[2] = (lenTag >> 8) & 0xFF;
            header[3] = lenTag & 0xFF;

            std::vector<uint8_t> payload;
            payload.insert(payload.end(), header.begin(), header.end());
            payload.insert(payload.end(), salt.begin(), salt.end());
            payload.insert(payload.end(), nonce.begin(), nonce.end());
            payload.insert(payload.end(), tag.begin(), tag.end());
            payload.insert(payload.end(), cipherText.begin(), cipherText.end());

            result.data = payload;
            result.success = true;
        }
        catch (const std::exception& e) {
            result.errorMessage = std::string("Encryption Failed: ") + e.what();
        }

        return result;
    }

    CryptoResult decryptSymmetric(const std::vector<uint8_t>& binaryPayload, const std::vector<uint8_t>& masterKey) {
        CryptoResult result;
        result.success = false;

        if (binaryPayload.size() < 20) {
            result.errorMessage = "Payload is too short to contain header and salt.";
            return result;
        }

        try {
            size_t lenSalt = 16;
            uint16_t lenNonce = (binaryPayload[0] << 8) | binaryPayload[1];
            uint16_t lenTag = (binaryPayload[2] << 8) | binaryPayload[3];
            size_t expectedMinLength = 4 + lenSalt + lenTag + lenNonce;

            if (binaryPayload.size() < expectedMinLength) {
                result.errorMessage = "Payload is corrupted or incomplete.";
                return result;
            }

            auto it = binaryPayload.begin() + 4;

            std::vector<uint8_t> salt(it, it + lenSalt);
            it += lenSalt;

            std::vector<uint8_t> nonce(it, it + lenNonce);
            it += lenNonce;

            std::vector<uint8_t> tag(it, it + lenTag);
            it += lenTag;

            std::vector<uint8_t> cipherText(it, binaryPayload.end());

            std::vector<uint8_t> messageKey(32);
            CryptoPP::HKDF<CryptoPP::SHA256> hkdf;

            hkdf.DeriveKey(
                messageKey.data(), messageKey.size(),
                masterKey.data(), masterKey.size(),
                salt.data(), salt.size(),
                nullptr, 0
            );

            CryptoPP::GCM<CryptoPP::AES>::Decryption d;

            d.SetKeyWithIV(
                messageKey.data(), messageKey.size(),
                nonce.data(), nonce.size()
            );

            std::string cipherAndTag;
            cipherAndTag.append(cipherText.begin(), cipherText.end());
            cipherAndTag.append(tag.begin(), tag.end());

            std::string recoveredPlaintext;

            CryptoPP::AuthenticatedDecryptionFilter df(
                d,
                new CryptoPP::StringSink(recoveredPlaintext),
                CryptoPP::AuthenticatedDecryptionFilter::DEFAULT_FLAGS,
                lenTag
            );

            df.ChannelPut("", (const CryptoPP::byte*)cipherAndTag.data(), cipherAndTag.size());
            df.ChannelMessageEnd("");

            result.data = std::vector<uint8_t>(recoveredPlaintext.begin(), recoveredPlaintext.end());
            result.success = true;
        }
        catch (const CryptoPP::HashVerificationFilter::HashVerificationFailed&) {
            result.errorMessage = "Decryption Failed: Tag verification failed (Data altered or wrong key).";
        }
        catch (const CryptoPP::Exception& e) {
            result.success = false;
            result.errorMessage = std::string("Decryption Error: ") + e.what();
        }
        return result;
    }

    HandshakeInitResult handshakeInitiate() {
        HandshakeInitResult result;
        result.success = false;

        try {
            CryptoPP::AutoSeededRandomPool prng;

            CryptoPP::DL_PrivateKey_EC<CryptoPP::ECP> privateKey;
            privateKey.Initialize(prng, CryptoPP::ASN1::secp256r1());

            CryptoPP::DL_PublicKey_EC<CryptoPP::ECP> publicKey;
            privateKey.MakePublicKey(publicKey);

            std::string pubDer, pubBase64;
            publicKey.Save(CryptoPP::StringSink(pubDer).Ref());

            CryptoPP::StringSource(pubDer, true,
                new CryptoPP::Base64Encoder(new CryptoPP::StringSink(pubBase64), true, 64)
            );
            std::string pubPem = "-----BEGIN PUBLIC KEY-----\n" + pubBase64 + "-----END PUBLIC KEY-----\n";

            std::string privDer, privBase64;
            privateKey.Save(CryptoPP::StringSink(privDer).Ref());

            CryptoPP::StringSource(privDer, true,
                new CryptoPP::Base64Encoder(new CryptoPP::StringSink(privBase64), true, 64)
            );
            std::string privPem = "-----BEGIN PRIVATE KEY-----\n" + privBase64 + "-----END PRIVATE KEY-----\n";

            result.payloadText = pubPem;
            result.privKeyPem = privPem;
            result.success = true;

        }
        catch (const CryptoPP::Exception& e) {
            result.errorMessage = std::string("Handshake Init Failed: ") + e.what();
        }

        return result;
    }

    std::string extractBase64FromPem(const std::string& pem) {
        std::string b64;
        std::istringstream stream(pem);
        std::string line;
        while (std::getline(stream, line)) {
            if (line.find("-----BEGIN") == std::string::npos && line.find("-----END") == std::string::npos) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                b64 += line;
            }
        }
        return b64;
    }

    HandshakeVerifyResult handshakeVerify(const std::vector<uint8_t>& responsePayload,
                                          const std::string& victimPrivKeyPem,
                                          const std::string& attackerStaticPubKeyPem) {
        HandshakeVerifyResult result;
        result.success = false;

        try {
            uint16_t lenKey = (responsePayload[0] << 8) | responsePayload[1];

            std::string attackerEphPubBytes(responsePayload.begin() + 2, responsePayload.begin() + 2 + lenKey);
            std::string signature(responsePayload.begin() + lenKey + 2, responsePayload.end());

            std::string staticDer;
            CryptoPP::StringSource(extractBase64FromPem(attackerStaticPubKeyPem), true, new CryptoPP::Base64Decoder(new CryptoPP::StringSink(staticDer)));
            CryptoPP::DL_PublicKey_EC<CryptoPP::ECP> staticPubKey;
            staticPubKey.Load(CryptoPP::StringStore(staticDer).Ref());

            std::string privDer;
            CryptoPP::StringSource(extractBase64FromPem(victimPrivKeyPem), true, new CryptoPP::Base64Decoder(new CryptoPP::StringSink(privDer)));
            CryptoPP::DL_PrivateKey_EC<CryptoPP::ECP> victimPrivKey;
            victimPrivKey.Load(CryptoPP::StringStore(privDer).Ref());

            std::string ephPubDer;
            CryptoPP::StringSource(extractBase64FromPem(attackerEphPubBytes), true, new CryptoPP::Base64Decoder(new CryptoPP::StringSink(ephPubDer)));
            CryptoPP::DL_PublicKey_EC<CryptoPP::ECP> attackerEphPubKey;
            attackerEphPubKey.Load(CryptoPP::StringStore(ephPubDer).Ref());

            CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::Verifier verifier(staticPubKey);

            bool isValidSignature = verifier.VerifyMessage(
                (const CryptoPP::byte*)attackerEphPubBytes.data(), attackerEphPubBytes.size(),
                (const CryptoPP::byte*)signature.data(), signature.size()
            );

            if (!isValidSignature) {
                throw std::runtime_error("Server Signature is FAKE! Handshake hijacked.");
            }

            const CryptoPP::Integer& d = victimPrivKey.GetPrivateExponent();
            const CryptoPP::ECP::Point& Q = attackerEphPubKey.GetPublicElement();

            const CryptoPP::ECP::Point sharedPoint = victimPrivKey.GetGroupParameters().GetCurve().ScalarMultiply(Q, d);

            std::vector<uint8_t> sharedSecret(32);
            sharedPoint.x.Encode(sharedSecret.data(), sharedSecret.size());

            std::vector<uint8_t> masterKey(32);
            CryptoPP::HKDF<CryptoPP::SHA256> hkdf;
            std::string saltText = "handshake";

            hkdf.DeriveKey(
                masterKey.data(), masterKey.size(),
                sharedSecret.data(), sharedSecret.size(),
                (const CryptoPP::byte*)saltText.data(), saltText.size(),
                nullptr, 0
            );

            result.masterKey = masterKey;
            result.success = true;

        } catch (const std::exception& e) {
            result.errorMessage = std::string("Handshake Verify Failed: ") + e.what();
        }

        return result;
    }
}