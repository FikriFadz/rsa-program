#include "rsa.h"
#include <stdio.h>
#include <gmp.h>
#include <time.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>

// initialization struct untuk RSAPublicKey
// void init_rsa_public_key(RSAPublicKey *pub_key){
//     mpz_init(pub_key->n);
//     mpz_init(pub_key->e);
// }

// void clear_rsa_public_key(RSAPublicKey *pub_key){
//     mpz_clear(pub_key->n);
//     mpz_clear(pub_key->e);
// }

// // initialization struct untuk RSAPrivateKey
// void init_rsa_private_key(RSAPrivateKey *priv_key){
//     mpz_init(priv_key->n);
//     mpz_init(priv_key->d);
// }

// void clear_rsa_private_key(RSAPrivateKey *priv_key){
//     mpz_clear(priv_key->n);
//     mpz_clear(priv_key->d);
// }

void init_struct(
    RSAPublicKey *pub_key,
    RSAPrivateKey *priv_key,
    Plaintext user_input,
    Ciphertext cipher
){
    mpz_inits(pub_key->n, pub_key->e, priv_key->n, priv_key->d, user_input, cipher, NULL);
}

void clear_struct(
    RSAPublicKey *pub_key,
    RSAPrivateKey *priv_key,
    Plaintext user_input,
    Ciphertext cipher
){
    mpz_clears(pub_key->n, pub_key->e, priv_key->n, priv_key->d, user_input, cipher, NULL);
}

//function untuk process encryption 
//RSA menggunakan formula C = M^e mod n
//M = message, e = public key
//n = modulus, c = ciphertext
void encrypt(
    mpz_t cipher,
    mpz_t message,
    RSAPublicKey *pub_key)
{
    mpz_powm_sec(cipher, message, pub_key->e, pub_key->n);
}

//function untuk process decryption
//RSA menggunakan formula M = C^d mod n
//d = private key
void decrypt(
    mpz_t message,
    mpz_t cipher,
    RSAPrivateKey *priv_key)
{
    mpz_powm_sec(message, cipher, priv_key->d, priv_key->n);
}

//function untuk generate random prime
void generate_random_prime(
    mpz_t p,
    mpz_t q,
    gmp_randstate_t state)
{
    //generate nombor secara random tapi 
    //limit pada 1024-bits (128 bytes)
    mpz_urandomb(p, state, 1024);
    
    //
    mpz_setbit(p, 1023);
    
    //cari nombor prime terdekat dengan random
    //number yang dah di generate pada function
    //mpz_urandomb di atas
    //contoh kalau random tu generate 1001 then
    //nanti dia akan cari prime number lepas 1001
    //jadi 1013 contohnya
    //kenapa kena guna prime number sebab
    //prime number susah untuk difactorization 
    //(pecahkan semula result nombor  untuk dapat nombor asal)
    mpz_nextprime(p, p);
    gmp_printf("Value of p: %Zd\n\n", p);

    mpz_urandomb(q, state, 1024);
    mpz_setbit(q, 1023);
    mpz_nextprime(q, q);
    gmp_printf("Value of q: %Zd\n\n", q);
}

//function untuk Key Generation
int keygen(
    mpz_t p,
    mpz_t q,
    RSAPublicKey *pub_key,
    RSAPrivateKey *priv_key,
    mpz_t p_minus1,
    mpz_t q_minus1,
    mpz_t phi,
    mpz_t gcd_result,
    gmp_randstate_t state)
{
    //carik nilai n guna formula n = p * q
    //mpz_mul(n, p, q);
    mpz_mul(pub_key->n, p, q);
    
    //nak kira berapa banyak bit yang n pakai 
    //kenapa kena guna 2 sebab base 2 adalah binary
    //kalau guna 10 untuk case 2048 bit akan dapat
    //617 digit nombor
    size_t n_bits = mpz_sizeinbase(pub_key->n, 2);
    gmp_printf("Number of bits in n: %zu\n\n", n_bits);

    //formula untuk kira Euler Totient phi(n) = (p - 1)(q - 1)
    mpz_sub_ui(p_minus1, p, 1); 
    mpz_sub_ui(q_minus1, q, 1);
    mpz_mul(phi, p_minus1, q_minus1);
    gmp_printf("Phi: %Zd\n\n", phi);

   do{
    // generate random number
    mpz_urandomm(pub_key->e, state, phi);

    // e >= 3
    if(mpz_cmp_ui(pub_key->e, 3) < 0){
        continue;
    }

    // ensure e nombor ganjil
    if(mpz_even_p(pub_key->e)){
        continue;
    }

    // kira gcd
    mpz_gcd(gcd_result, pub_key->e, phi);

   }while(mpz_cmp_ui(gcd_result, 1) != 0);

   gmp_printf("Public exponent e: %Zd\n\n", pub_key->e);

    //function untuk carik private key
    int inv_exists = mpz_invert(priv_key->d, pub_key->e, phi);
    mpz_set(priv_key->n, pub_key->n);

    //if statement untuk check samada function mpz_invert
    //tu return success ataupun failed, kalau return 1
    //then private key generation is success kalau return 0
    //then failed dan kena generate new primes number
    if (inv_exists == 0){
        printf("Need new primes.\n\n");
        return 0;
    }

    return 1;
}

//function untuk print value variable
void printing(
    RSAPublicKey *pub_key,
    RSAPrivateKey *priv_key)
{
    printf("Public Key (n, e):\n");
    gmp_printf("%Zd%Zd\n\n", pub_key->n, pub_key->e);

    printf("Private Key (n, d):\n");
    gmp_printf("%Zd%Zd\n\n", priv_key->n, priv_key->d);
}

//function untuk handle message encryption
void message_encryption(
    mpz_t message,
    mpz_t cipher,
    RSAPublicKey *pub_key,
    char* user_input)
{
    //kena guna function ni untuk tukar String text dari
    //user input kepada big number since RSA dia tak encrypt
    //string, dia encrypt number
    //maksud parameter yang digunakan dalam function ni adalah
    //mpz_t rop = tempat simpan nilai integer lepas dah convert, 
    //size_t count = block yang ada dalam op, 
    //int order = urutan blok dibaca,
    //size_t size = saiz setiap blok,
    //int endian = susunan byte dalam satu blok, 
    //size_t nails = bilangan bit yang tidak digunakan dalam setiap blok, 
    //const void *op = input data yang ingin diproses kan
    
    //1.kenapa guna strlen(userinput)? sebab function ni nak tentukan 
    //berapa banyak blok yang dibaca. jadi kalau user input
    //adalah hello maka block hanya ada 5 dalam op, kalau hi
    //block hanya ada 2.

    //2.kenapa guna sizeof(char) instead of 1? sebab standard C dah
    //declare yang sizeof(char) == 1 byte so kalau letak either one
    //sama je nilainya. jadi kenapa tak guna 1? sebab senang nak
    //debug. kalau letak 1 je boleh timbulkan kekeliruan. 1 apa?
    //1 byte? 1 bit? 1 digit? 

    //3.kalau dekat size block bukan 1, apa jadi dekat endian?
    //contoh kalau size block adalah 4, 
    //A B C D = 4 bytes, so hanya guna 1 block je
    //jadi dalam block tu akan jadi [41 42 43 44]
    //so kalau endian=0 (native endian), 
    //susunan akan jadi [41 42 43 44] / [44 43 42 41] depends on
    //that machine
    //kalau endian=1, susunan akan jadi [41 42 43 44]
    //kalau endian=-1, susunan akan jadi [44 43 42 41]
    //jadi better guna 1 lah kan? ya kalau nak data tu disusun dalam 
    //format big-endian dan -1 kalau nak data tu disusun dalam
    //format little-endian //check semula secara details big dan little

    //4. bila nak guna 1 block 1 byte, bila nak guna 
    //1 block 2 bytes dan so on ? kalau nak data tu byte-by-byte
    //then guna 1(char), kalau nak data dalam 16-bit guna 2 bytes(uint16_t), 
    //32-bit guna 4 bytes(uint32_t) satu block dan 
    //8 bytes untuk 64-bit(uint64_t)

    //5.kenapa nails 0? sebab nak gunakan keseluruhan 8 bit dalam
    //process ni. sebab kalau nails 2 contohnya, dia akan ignore
    //2 dari belakang so nanti system akan baca 6 bit dari depan
    //sahaja
    mpz_import(message, strlen(user_input), 1, 1, 0, 0, user_input);
    
    //nak kira berapa bits lepas dah tukar String ke GMP's Big Num
    size_t message_bits = mpz_sizeinbase(message, 2);
    gmp_printf("Number of bits in message: %zu\n\n", message_bits);

    //generate Ciphertext
    encrypt(cipher, message, pub_key);
    gmp_printf("Ciphertext: %Zd\n\n", cipher);
}

//function untuk handle message decryption
void message_decryption(
    mpz_t message,
    mpz_t cipher,
    RSAPrivateKey *priv_key)
{
    //call decrypt function untuk dapatkan semula 
    //GMP's Big Num asal
    decrypt(message, cipher, priv_key);
    
    //declare variable count guna data type size_t
    //kenapa kena ada sebab nak create block untuk
    //simpan byte yang akan digunakan oleh function mpz_export
    size_t count;

    char decrypted_message[1024];

    //kena guna function ni untuk tukar Big Number kepada
    //String
    //maksud parameter yang digunakan dalam function ni adalah
    //void *rop = tempat store result export, 
    //size_t countp = store berapa banyak block yang akan diexport, 
    //int order = susunan block,
    //size_t size = saiz setiap block,
    //int endian = susunan byte dalam block, 
    //size_t nails = bit yang tak digunakan, 
    //const mpz_t op = Big Num GMP yang ingin ditukar ke String
    mpz_export(decrypted_message, &count, 1, sizeof(char), 0, 0, message);
    
    //ni adalal null terminator untuk string, dalam C
    //kalau tak letak line ni, system takkan tahu kat mana
    //hujung string.
    decrypted_message[count] = '\0';
    printf("Decrypted message: %s\n", decrypted_message);
}

// hashing function
void message_hashing(
    const char *user_input,
    unsigned char *hash,
    unsigned int *hash_len
){
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();

    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, user_input, strlen(user_input));
    EVP_DigestFinal_ex(ctx, hash, hash_len);

    EVP_MD_CTX_free(ctx);
    // printf("SHA-256 Hashing Function: ");
    // for (unsigned int i = 0; i < *hash_len; i++){
    //     printf("%02x", hash[i]);
    // }
    // printf("\n\n");
}

//betulkan parameter hash_mpz tak perlu hantar pon
void message_signature(
    unsigned char *hash,
    unsigned int *hash_len,
    mpz_t hash_mpz,
    mpz_t signature,
    RSAPrivateKey *priv_key)
{
   mpz_import(hash_mpz, *hash_len, 1, 1, 0, 0, hash);
   //gmp_printf("Hash as mpz_t: %Zd\n\n", hash_mpz);

   //Signature = hash^d mod n
   mpz_powm_sec(signature, hash_mpz, priv_key->d, priv_key->n);
   gmp_printf("Signature Value: %Zd\n\n", signature);
}

void message_verification(
    mpz_t verified_hash,
    mpz_t signature,
    RSAPublicKey *pub_key,
    mpz_t hash_mpz,
    unsigned int hash_len)
{
    //Verified Hash = Signature^e mod n
    mpz_powm_sec(verified_hash, signature, pub_key->e, pub_key->n);

    // Compare hash asal dengan recovered hash
    if(mpz_cmp(hash_mpz, verified_hash) == 0){
        printf("Signature VALID\n");
    }else{
        printf("Signature INVALID\n");
    }

    // Export recovered hash kepada byte array
    unsigned char recovered_bytes[EVP_MAX_MD_SIZE];
    size_t recovered_len = 0;

    mpz_export(recovered_bytes, &recovered_len, 1, 1, 0, 0, verified_hash);
    printf("Recovered Hash: ");

    for(size_t i = 0; i < recovered_len; i++){
        printf("%02x", recovered_bytes[i]);
    }

    printf("\n");
}

//function untuk clear memory
void clear_memory(
    mpz_t p,
    mpz_t q,
    RSAPublicKey *pub_key,
    RSAPrivateKey *priv_key,
    mpz_t p_minus1,
    mpz_t q_minus1,
    mpz_t phi,
    mpz_t gcd_result,
    mpz_t message,
    mpz_t cipher,
    gmp_randstate_t state)
{
    mpz_clears(p, q, p_minus1, q_minus1, phi, gcd_result, message, cipher, NULL);
    clear_rsa_public_key(pub_key);
    clear_rsa_private_key(priv_key);
    gmp_randclear(state);
}