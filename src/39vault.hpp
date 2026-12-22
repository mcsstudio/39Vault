#pragma once
// Lõi mã hóa cục bộ AES-256-GCM + PBKDF2-HMAC-SHA256 dùng trực tiếp Windows CNG (bcrypt.h)
// Ưu điểm: KHÔNG phụ thuộc OpenSSL ngoài, file .exe siêu nhỏ (~1.5 MB), ăn cực ít RAM (~6-12 MB).
// Tương thích cùng cấu trúc envelope JSON .vault của KétKhóa.

#include <windows.h>
#include <bcrypt.h>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace ketkhoa {

struct EncryptedBlob {
    std::vector<uint8_t> salt;       // 16 bytes
    std::vector<uint8_t> iv;         // 12 bytes
    std::vector<uint8_t> ciphertext; // ciphertext + 16-byte GCM tag
    uint32_t iterations = 600000;
};

inline std::vector<uint8_t> derive_pbkdf2_sha256(
    const std::string& password,
    const std::vector<uint8_t>& salt,
    uint32_t iterations
) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
        throw std::runtime_error("Khong mo duoc SHA256 HMAC provider");
    }

    std::vector<uint8_t> key(32);
    NTSTATUS status = BCryptDeriveKeyPBKDF2(
        hAlg,
        reinterpret_cast<PUCHAR>(const_cast<char*>(password.data())),
        static_cast<ULONG>(password.size()),
        const_cast<PUCHAR>(salt.data()),
        static_cast<ULONG>(salt.size()),
        iterations,
        key.data(),
        static_cast<ULONG>(key.size()),
        0
    );
    BCryptCloseAlgorithmProvider(hAlg, 0);

    if (status != 0) {
        throw std::runtime_error("Loi dan xuat khoa PBKDF2");
    }
    return key;
}

inline EncryptedBlob encrypt_aes256_gcm(
    const std::vector<uint8_t>& plaintext,
    const std::string& master_password,
    uint32_t iterations = 600000
) {
    EncryptedBlob out;
    out.salt.resize(16);
    out.iv.resize(12);
    out.iterations = iterations;

    BCryptGenRandom(nullptr, out.salt.data(), 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    BCryptGenRandom(nullptr, out.iv.data(), 12, BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    auto key = derive_pbkdf2_sha256(master_password, out.salt, iterations);

    BCRYPT_ALG_HANDLE hAes = nullptr;
    BCryptOpenAlgorithmProvider(&hAes, BCRYPT_AES_ALGORITHM, nullptr, 0);
    BCryptSetProperty(hAes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0);

    BCRYPT_KEY_HANDLE hKey = nullptr;
    BCryptGenerateSymmetricKey(hAes, &hKey, nullptr, 0, key.data(), static_cast<ULONG>(key.size()), 0);

    std::vector<uint8_t> cipher(plaintext.size());
    std::vector<uint8_t> tag(16);

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = out.iv.data();
    authInfo.cbNonce = 12;
    authInfo.pbTag = tag.data();
    authInfo.cbTag = 16;

    ULONG bytesWritten = 0;
    NTSTATUS status = BCryptEncrypt(
        hKey,
        const_cast<PUCHAR>(plaintext.data()),
        static_cast<ULONG>(plaintext.size()),
        &authInfo,
        nullptr, 0,
        cipher.data(),
        static_cast<ULONG>(cipher.size()),
        &bytesWritten, 0
    );

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAes, 0);
    SecureZeroMemory(key.data(), key.size());

    if (status != 0) throw std::runtime_error("Loi ma hoa AES-256-GCM");

    out.ciphertext = std::move(cipher);
    out.ciphertext.insert(out.ciphertext.end(), tag.begin(), tag.end());
    return out;
}

} // namespace ketkhoa
