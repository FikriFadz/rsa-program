#ifndef RSA_H
#define RSA_H

#include <gmp.h>
#include <openssl/evp.h>

// ============================================
// STRUCT DEFINITIONS
// ============================================

// Public Key Structure
typedef struct {
    mpz_t n;      // Modulus
    mpz_t e;      // Public exponent
} RSAPublicKey;

// Private Key Structure
typedef struct {
    mpz_t n;      // Modulus
    mpz_t d;      // Private exponent
} RSAPrivateKey;

// Complete Key Pair Structure
typedef struct {
    mpz_t n;      // Modulus
    mpz_t e;      // Public exponent
    mpz_t d;      // Private exponent
} RSAKeyPair;

// ============================================
// FUNCTION PROTOTYPES (Original functions)
// ============================================

// Original encryption function
void encrypt(mpz_t cipher, mpz_t message, mpz_t e, mpz_t n);

// Original decryption function
void decrypt(mpz_t message, mpz_t cipher, mpz_t d, mpz_t n);

// Original random prime generation
void generate_random_prime(mpz_t p, mpz_t q, gmp_randstate_t state);

// Original key generation
int keygen(mpz_t p, mpz_t q, mpz_t n, mpz_t p_minus1, mpz_t q_minus1, 
           mpz_t phi, mpz_t e, mpz_t d, mpz_t gcd_result, gmp_randstate_t state);

// Original printing function
void printing(mpz_t n, mpz_t e, mpz_t d);

// Original message encryption
void message_encryption(mpz_t message, mpz_t cipher, mpz_t e, mpz_t n, char* user_input);

// Original message decryption
void message_decryption(mpz_t message, mpz_t cipher, mpz_t d, mpz_t n);

// Original hashing function
void message_hashing(const char *user_input, unsigned char *hash, unsigned int *hash_len);

// Original sign function
void message_signation(unsigned char *hash, unsigned int *hash_len, mpz_t hash_mpz, 
                       mpz_t signature, mpz_t d, mpz_t n);

// Original verification function
void message_verification(mpz_t verified_hash, mpz_t signature, mpz_t e, mpz_t n, 
                          mpz_t hash_mpz, unsigned int hash_len);

// Original clear memory function
void clear_memory(mpz_t p, mpz_t q, mpz_t n, mpz_t p_minus1, mpz_t q_minus1, 
                  mpz_t phi, mpz_t e, mpz_t d, mpz_t gcd_result, 
                  mpz_t message, mpz_t cipher, gmp_randstate_t state);

#endif // RSA_H