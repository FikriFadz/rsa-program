#include <stdio.h>
#include <gmp.h>
#include <time.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include "rsa.h"

int main(){
    RSAPublicKey public_key;
    RSAPrivateKey private_key;
    Plaintext message;
    Ciphertext cipher;
    Signature signature;
    Hash hash;
    
    gmp_randstate_t state;
    char user_input[1024];
    char decrypted_message[1024];
    int keygen_success = 0;

    // setup semua initialization - sekali jalan je
    setup_state(&state);
    init_struct(&public_key, &private_key, &message, &cipher, &signature, &hash);

    while(keygen_success == 0){
        keygen_success = keygen(&public_key, &private_key, state);

        if(keygen_success == 0){
            printf("Key generation failed, trying with new primes...\n\n");
        }
    }

    printing(&public_key, &private_key);

    printf("Enter a message to encrypt: ");
    fgets(user_input, sizeof(user_input), stdin);
    printf("\n");
    
    // hash
    message_hashing(user_input, &hash);
    printf("SHA-256 Main function: ");
    for (unsigned int i = 0; i < hash.len; i++){
        printf("%02x", hash.bytes[i]);
    }
    printf("\n\n");

    // convert hash bytes -> mpz
    hash_to_mpz(&hash);

    // encrypt
    userinput_to_mpzt(&message, user_input);
    message_encryption(&message, &cipher, &public_key);

    // sign & verify
    message_signature(&hash, &signature, &private_key);
    message_verification(&signature, &public_key, &hash);

    // decrypt
    message_decryption(&message, &cipher, &private_key);
    mpzt_to_originalmessage(decrypted_message, sizeof(decrypted_message), &message);
    printf("Decrypted message: %s\n", decrypted_message);
    
    clear_memory(&public_key, &private_key, &message, &cipher, &signature, &hash, state);

    return 0;
}