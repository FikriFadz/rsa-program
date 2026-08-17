#ifndef RSA_H
#define RSA_H

#include <gmp.h>
#include <openssl/evp.h>

typedef struct {
    mpz_t n;
    mpz_t e;
} RSAPublicKey;

typedef struct {
    mpz_t n;
    mpz_t d;
} RSAPrivateKey;

typedef struct {
    mpz_t plaintext_value;
} Plaintext;

typedef struct {
    mpz_t ciphertext_value;
} Ciphertext;

typedef struct {
    mpz_t signature_value;
} Signature;

// satu struct Hash untuk semua - ada bytes dan mpz version
typedef struct {
    unsigned char bytes[EVP_MAX_MD_SIZE];
    unsigned int len;
    mpz_t hash_value;
} Hash;

// init struct - sekarang termasuk Hash
void init_struct(RSAPublicKey *pub_key, RSAPrivateKey *priv_key, Plaintext *user_input, Ciphertext *cipher, Signature *signature, Hash *hash);

int keygen(RSAPublicKey *pub_key, RSAPrivateKey *priv_key, gmp_randstate_t state);

void encrypt(Ciphertext *cipher, Plaintext *message, RSAPublicKey *pub_key);
void decrypt(Plaintext *message, Ciphertext *cipher, RSAPrivateKey *priv_key);

// conversion functions
void userinput_to_mpzt(Plaintext *message, const char *user_input);
void mpzt_to_originalmessage(char *output, size_t output_size, Plaintext *message);

// crypto functions
void message_encryption(Plaintext *message, Ciphertext *cipher, RSAPublicKey *pub_key);
void message_decryption(Plaintext *message, Ciphertext *cipher, RSAPrivateKey *priv_key);

// hash functions - semua guna satu struct Hash
void message_hashing(const char *user_input, Hash *hash);
void hash_to_mpz(Hash *hash);
void message_signature(Hash *hash, Signature *signature, RSAPrivateKey *priv_key);
void message_verification(Signature *signature, RSAPublicKey *pub_key, Hash *hash);

void printing(RSAPublicKey *pub_key, RSAPrivateKey *priv_key);
void clear_memory(RSAPublicKey *pub_key, RSAPrivateKey *priv_key, Plaintext *message, Ciphertext *cipher, Signature *signature, Hash *hash, gmp_randstate_t state);
void setup_state(gmp_randstate_t *state);

#endif