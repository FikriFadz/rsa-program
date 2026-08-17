#include <stdio.h>
#include <gmp.h>
#include <time.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include "rsa.h"

int keygen1(int keylength, RSAPublicKey *pub_key, RSAPrivateKey *priv_key){
    mpz_t p, q, p_minus1, q_minus1, phi, gcd_result;
    mpz_inits(p, q, p_minus1, q_minus1, phi, gcd_result, NULL);
    gmp_randstate_t state;
    gmp_randinit_mt(state);
    gmp_randseed_ui(state, time(NULL));

    mpz_mul(pub_key->n, p, q);
    mpz_sub_ui(p_minus1, p, 1); 
    mpz_sub_ui(q_minus1, q, 1);
    mpz_mul(phi, p_minus1, q_minus1);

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
   int inv_exists = mpz_invert(priv_key->d, pub_key->e, phi);
    mpz_set(priv_key->n, pub_key->n);

    mpz_clears(p, q, p_minus1, q_minus1, phi, gcd_result);
    return 0;
}

int encrypt1(Ciphertext cipher, Plaintext message, RSAPublicKey *pub_key){
    mpz_inits(cipher->cipher, NULL);

    mpz_import(message->user_input, strlen(user_input), 1, 1, 0, 0, user_input);

    
    mpz_powm_sec(cipher, message->user_input, pub_key->e, pub_key->n);

    mpz_clears(cipher, message->user_input, pub_key->e, pub_key->n);
    return 0;
}

int decrypt1(Plaintext message, Ciphertext cipher, RSAPrivateKey *priv_key){
    mpz_inits(message->user_input, NULL);

    mpz_powm_sec(message, cipher->cipher, priv_key->d, priv_key->n);

    mpz_export(decrypted_message, &count, 1, sizeof(char), 0, 0, message);
    decrypted_message[count] = '\0';
    printf("Decrypted message: %s\n", decrypted_message);

    mpz_clears(message, cipher->cipher, priv_key->d, priv_key->n);
    return 0;
}

int main(){
    RSAPublicKey public_key;
    RSAPrivateKey private_key;
    Ciphertext cipher_text;
    Plaintext plain_text;

    keygen(256, public_key, private_key);
    encrypt(cipher_text, plain_text, public_key);
    decrypt(plain_text, cipher_text, private_key);

    return 0;
}
