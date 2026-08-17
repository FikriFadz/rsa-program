#include "rsa.h"
#include <stdio.h>
#include <gmp.h>
#include <time.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>

void init_struct(
    RSAPublicKey *pub_key,
    RSAPrivateKey *priv_key,
    Plaintext *user_input,
    Ciphertext *cipher,
    Signature *signature,
    Hash *hash
){
    // initialize semua mpz_t
    mpz_inits(pub_key->n, pub_key->e, priv_key->n, priv_key->d, 
              user_input->plaintext_value, cipher->ciphertext_value, 
              signature->signature_value, hash->hash_value, NULL);
    
    // initialize non-mpz fields dalam Hash
    hash->len = 0;
    memset(hash->bytes, 0, EVP_MAX_MD_SIZE);
}

void setup_state(gmp_randstate_t *state)
{
    gmp_randinit_mt(*state);
    gmp_randseed_ui(*state, time(NULL));
}

void encrypt(
    Ciphertext *cipher,
    Plaintext *message,
    RSAPublicKey *pub_key)
{
    mpz_powm_sec(cipher->ciphertext_value, message->plaintext_value, pub_key->e, pub_key->n);
}

void decrypt(
    Plaintext *message,
    Ciphertext *cipher,
    RSAPrivateKey *priv_key)
{
    mpz_powm_sec(message->plaintext_value, cipher->ciphertext_value, priv_key->d, priv_key->n);
}

void generate_random_prime(
    mpz_t p,
    mpz_t q,
    gmp_randstate_t state)
{
    mpz_urandomb(p, state, 1024);
    mpz_setbit(p, 1023);
    mpz_nextprime(p, p);
    gmp_printf("Value of p: %Zd\n\n", p);

    mpz_urandomb(q, state, 1024);
    mpz_setbit(q, 1023);
    mpz_nextprime(q, q);
    gmp_printf("Value of q: %Zd\n\n", q);
}

int keygen(
    RSAPublicKey *pub_key,
    RSAPrivateKey *priv_key,
    gmp_randstate_t state)
{
    mpz_t p, q, phi, gcd_result, p_minus1, q_minus1;
    mpz_inits(p, q, phi, gcd_result, p_minus1, q_minus1, NULL);
    
    generate_random_prime(p, q, state);

    mpz_mul(pub_key->n, p, q);

    size_t n_bits = mpz_sizeinbase(pub_key->n, 2);
    gmp_printf("Number of bits in n: %zu\n\n", n_bits);

    mpz_sub_ui(p_minus1, p, 1);
    mpz_sub_ui(q_minus1, q, 1);
    mpz_mul(phi, p_minus1, q_minus1);
    gmp_printf("Phi: %Zd\n\n", phi);

    do{
        mpz_urandomm(pub_key->e, state, phi);

        if(mpz_cmp_ui(pub_key->e, 3) < 0){
            continue;
        }

        if(mpz_even_p(pub_key->e)){
            continue;
        }

        mpz_gcd(gcd_result, pub_key->e, phi);

    }while(mpz_cmp_ui(gcd_result, 1) != 0);

    gmp_printf("Public exponent e: %Zd\n\n", pub_key->e);

    int inv_exists = mpz_invert(priv_key->d, pub_key->e, phi);
    mpz_set(priv_key->n, pub_key->n);

    mpz_clears(p, q, phi, gcd_result, p_minus1, q_minus1, NULL);

    if (inv_exists == 0){
        printf("Need new primes.\n\n");
        return 0;
    }

    return 1;
}

void printing(
    RSAPublicKey *pub_key,
    RSAPrivateKey *priv_key)
{
    printf("Public Key (n, e):\n");
    gmp_printf("%Zd%Zd\n\n", pub_key->n, pub_key->e);

    printf("Private Key (n, d):\n");
    gmp_printf("%Zd%Zd\n\n", priv_key->n, priv_key->d);
}

// conversion: text -> integer
void userinput_to_mpzt(Plaintext *message, const char *user_input)
{
    mpz_import(message->plaintext_value, strlen(user_input), 1, 1, 0, 0, user_input);
}

// conversion: integer -> text
void mpzt_to_originalmessage(char *output, size_t output_size, Plaintext *message)
{
    size_t count;
    mpz_export(output, &count, 1, sizeof(char), 0, 0, message->plaintext_value);
    output[count] = '\0';
}

void message_encryption(
    Plaintext *message,
    Ciphertext *cipher,
    RSAPublicKey *pub_key)
{
    size_t message_bits = mpz_sizeinbase(message->plaintext_value, 2);
    gmp_printf("Number of bits in message: %zu\n\n", message_bits);

    encrypt(cipher, message, pub_key);
    gmp_printf("Ciphertext: %Zd\n\n", cipher->ciphertext_value);
}

void message_decryption(
    Plaintext *message,
    Ciphertext *cipher,
    RSAPrivateKey *priv_key)
{
    decrypt(message, cipher, priv_key);
}

// hashing - isi hash.bytes dan hash.len
void message_hashing(
    const char *user_input,
    Hash *hash)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();

    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, user_input, strlen(user_input));
    EVP_DigestFinal_ex(ctx, hash->bytes, &hash->len);

    EVP_MD_CTX_free(ctx);
}

// convert hash.bytes -> hash.value (mpz_t)
void hash_to_mpz(Hash *hash)
{
    mpz_import(hash->hash_value, hash->len, 1, 1, 0, 0, hash->bytes);
}

// sign guna hash.value
void message_signature(
    Hash *hash,
    Signature *signature,
    RSAPrivateKey *priv_key)
{
    mpz_powm_sec(signature->signature_value, hash->hash_value, priv_key->d, priv_key->n);
    gmp_printf("Signature Value: %Zd\n\n", signature->signature_value);
}

// verify guna hash.value
void message_verification(
    Signature *signature,
    RSAPublicKey *pub_key,
    Hash *hash)
{
    mpz_t verified_hash;
    mpz_init(verified_hash);

    mpz_powm_sec(verified_hash, signature->signature_value, pub_key->e, pub_key->n);

    if(mpz_cmp(hash->hash_value, verified_hash) == 0){
        printf("Signature VALID\n");
    }else{
        printf("Signature INVALID\n");
    }

    unsigned char recovered_bytes[EVP_MAX_MD_SIZE];
    size_t recovered_len = 0;

    mpz_export(recovered_bytes, &recovered_len, 1, 1, 0, 0, verified_hash);
    printf("Recovered Hash: ");

    for(size_t i = 0; i < recovered_len; i++){
        printf("%02x", recovered_bytes[i]);
    }

    printf("\n");

    mpz_clear(verified_hash);
}

void clear_memory(
    RSAPublicKey *pub_key,
    RSAPrivateKey *priv_key,
    Plaintext *message,
    Ciphertext *cipher,
    Signature *signature,
    Hash *hash,
    gmp_randstate_t state)
{
    mpz_clears(pub_key->n, pub_key->e, priv_key->n, priv_key->d, 
               message->plaintext_value, cipher->ciphertext_value, 
               signature->signature_value, hash->hash_value, NULL);
    gmp_randclear(state);
}