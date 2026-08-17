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
    mpz_t user_input;
} Plaintext;

typedef struct {
    mpz_t cipher;
} Ciphertext;

// new function for struct
// void init_rsa_public_key(RSAPublicKey *pub_key);
// void clear_rsa_public_key(RSAPublicKey *pub_key);
// void init_rsa_private_key(RSAPrivateKey *priv_key);
// void clear_rsa_private_key(RSAPrivateKey *priv_key);
void init_struct(RSAPublicKey *pub_key, RSAPrivateKey *priv_key, Plaintext *user_input, Ciphertext *cipher);
void clear_struct(RSAPublicKey *pub_key, RSAPrivateKey *priv_key, Plaintext *user_input, Ciphertext *cipher);

// key management function
void generate_random_prime(mpz_t p, mpz_t q, gmp_randstate_t state);
int keygen(mpz_t p, mpz_t q, RSAPublicKey *pub_key, RSAPrivateKey *priv_key, mpz_t p_minus1, mpz_t q_minus1, mpz_t phi, mpz_t gcd_result, gmp_randstate_t state);

// encryption process
void encrypt(mpz_t cipher, mpz_t message, RSAPublicKey *pub_key);    

// message encryption
void message_encryption(mpz_t message, mpz_t cipher, RSAPublicKey *pub_key, char* user_input);

// decryption process
void decrypt(mpz_t message, mpz_t cipher, RSAPrivateKey *priv_key);

// message decryption
void message_decryption(mpz_t message, mpz_t cipher, RSAPrivateKey *priv_key);

// hashing
void message_hashing(const char *user_input, unsigned char *hash, unsigned int *hash_len);

// signing
void message_signature(unsigned char *hash, unsigned int *hash_len, mpz_t hash_mpz, mpz_t signature, RSAPrivateKey *priv_key);

// verifying
void message_verification(mpz_t verified_hash, mpz_t signature, RSAPublicKey *pub_key, mpz_t hash_mpz, unsigned int hash_len);

// utility
void printing(RSAPublicKey *pub_key, RSAPrivateKey *priv_key);
void clear_memory(mpz_t p, mpz_t q, RSAPublicKey *pub_key, RSAPrivateKey *priv_key, mpz_t p_minus1, mpz_t q_minus1, mpz_t phi, mpz_t gcd_result, mpz_t message, mpz_t cipher, gmp_randstate_t state);



// int encrypt1(Ciphertext *cipher, Plaintext *user_input, RSAPublicKey *pub_key);
// int decrypt1(Plaintext *message, Ciphertext *cipher, RSAPrivateKey *priv_key);
// int keygen1(int keylength, RSAPublicKey *pub_key, RSAPrivateKey *priv_key);
#endif