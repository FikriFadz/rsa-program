#include <stdio.h>
#include <gmp.h>
#include <time.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include "rsa.h"

int main(){
    gmp_randstate_t state;
    gmp_randinit_mt(state);
    gmp_randseed_ui(state, time(NULL));

    mpz_t p, q, n, p_minus1, q_minus1, phi, e, d, gcd_result, message, cipher, hash_mpz, signature, verified_hash, vhash_mpz;
    mpz_inits(p, q, n, p_minus1, q_minus1, phi, e, d, gcd_result, message, cipher, hash_mpz, signature, verified_hash, vhash_mpz, NULL);

    char user_input[1024];
    int keygen_success = 0;

    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len;

    while(keygen_success == 0){
        generate_random_prime(p, q, state);
        keygen_success = keygen(p, q, n, p_minus1, q_minus1, phi, e, d, gcd_result, state);

        if(keygen_success == 0){
            printf("Key generation failed, trying with new primes...\n\n");
        }
    }

    printing(n, e, d);

    printf("Enter a message to encrypt: ");
    fgets(user_input, sizeof(user_input), stdin);
    printf("\n\nUser input: %s\n\n", user_input);
    
    message_hashing(user_input, hash, &hash_len);
    printf("SHA-256 Main function: ");
    for (unsigned int i = 0; i < hash_len; i++){
        printf("%02x", hash[i]);
    }
    printf("\n\n");

    message_encryption(message, cipher, e, n, user_input);
    message_signation(hash, &hash_len, hash_mpz, signature, d, n);

    message_verification(verified_hash,signature,e,n,hash_mpz,hash_len);
    message_decryption(message, cipher, d, n);
    clear_memory(p, q, n, p_minus1, q_minus1, phi, e, d, gcd_result, message, cipher, state);

    return 0;
}