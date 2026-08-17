#include <stdio.h>
#include <gmp.h>
#include <time.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>

//function untuk process encryption 
//RSA menggunakan formula C = M^e mod n
//M = message, e = public key
//n = modulus, c = ciphertext
void encrypt(
    mpz_t cipher,
    mpz_t message,
    mpz_t e,
    mpz_t n)
{
    mpz_powm_sec(cipher, message, e, n);
}

//function untuk process decryption
//RSA menggunakan formula M = C^d mod n
//d = private key
void decrypt(
    mpz_t message,
    mpz_t cipher,
    mpz_t d,
    mpz_t n)
{
    mpz_powm_sec(message, cipher, d, n);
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
    gmp_printf("  p = %Zd\n", p);

    mpz_urandomb(q, state, 1024);
    mpz_setbit(q, 1023);
    mpz_nextprime(q, q);
    gmp_printf("  q = %Zd\n", q);
}

//function untuk Key Generation
int keygen(
    mpz_t p,
    mpz_t q,
    mpz_t n,
    mpz_t p_minus1,
    mpz_t q_minus1,
    mpz_t phi,
    mpz_t e,
    mpz_t d,
    mpz_t gcd_result,
    gmp_randstate_t state)
{
    //carik nilai n guna formula n = p * q
    mpz_mul(n, p, q);
    
    //nak kira berapa banyak bit yang n pakai 
    //kenapa kena guna 2 sebab base 2 adalah binary
    //kalau guna 10 untuk case 2048 bit akan dapat
    //617 digit nombor
    size_t n_bits = mpz_sizeinbase(n, 2);
    printf("  n bits = %zu\n", n_bits);

    //formula untuk kira Euler Totient phi(n) = (p - 1)(q - 1)
    mpz_sub_ui(p_minus1, p, 1); 
    mpz_sub_ui(q_minus1, q, 1);
    mpz_mul(phi, p_minus1, q_minus1);
    gmp_printf("  phi = %Zd\n", phi);

   do{
    // generate random number
    mpz_urandomm(e, state, phi);

    // e >= 3
    if(mpz_cmp_ui(e, 3) < 0){
        continue;
    }

    // ensure e nombor ganjil
    if(mpz_even_p(e)){
        continue;
    }

    // kira gcd
    mpz_gcd(gcd_result, e, phi);

   }while(mpz_cmp_ui(gcd_result, 1) != 0);

   gmp_printf("  e = %Zd\n", e);

    //function untuk carik private key
    int inv_exists = mpz_invert(d, e, phi);

    //if statement untuk check samada function mpz_invert
    //tu return success ataupun failed, kalau return 1
    //then private key generation is success kalau return 0
    //then failed dan kena generate new primes number
    if (inv_exists == 0){
        printf("  [!] d tidak wujud, perlu prime baru...\n");
        return 0;
    }

    return 1;
}

//function untuk print value variable
void printing(
    mpz_t n,
    mpz_t e,
    mpz_t d)
{
    printf("\n----------------------- KEY PAIR -----------------------\n");
    printf("Public Key  (n, e):\n");
    gmp_printf("  n = %Zd\n  e = %Zd\n", n, e);

    printf("\nPrivate Key (n, d):\n");
    gmp_printf("  n = %Zd\n  d = %Zd\n", n, d);
    printf("----------------------------------------------------------\n");
}

//function untuk handle message encryption
void message_encryption(
    mpz_t message,
    mpz_t cipher,
    mpz_t e,
    mpz_t n,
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

    printf("\n----------------------- ENCRYPTION -----------------------\n");
    printf("  Message bits : %zu\n", message_bits);

    //generate Ciphertext
    encrypt(cipher, message, e, n);
    gmp_printf("  Ciphertext   : %Zd\n", cipher);
    printf("-------------------------------------------------------------\n");
}

//function untuk handle message decryption
void message_decryption(
    mpz_t message,
    mpz_t cipher,
    mpz_t d,
    mpz_t n)
{
    //call decrypt function untuk dapatkan semula 
    //GMP's Big Num asal
    decrypt(message, cipher, d, n);
    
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

    printf("\n----------------------- DECRYPTION -----------------------\n");
    printf("  Decrypted message : %s\n", decrypted_message);
    printf("-------------------------------------------------------------\n");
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

void message_signation(
    unsigned char *hash,
    unsigned int *hash_len,
    mpz_t hash_mpz,
    mpz_t signature,
    mpz_t d,
    mpz_t n
){
   mpz_import(hash_mpz, *hash_len, 1, 1, 0, 0, hash);
   //gmp_printf("Hash as mpz_t: %Zd\n\n", hash_mpz);
   mpz_powm_sec(signature, hash_mpz, d, n);

   printf("\n------------------------- SIGNING -------------------------\n");
   gmp_printf("  Signature : %Zd\n", signature);
   printf("-------------------------------------------------------------\n");
}

void message_verification(
    mpz_t verified_hash,
    mpz_t signature,
    mpz_t e,
    mpz_t n,
    mpz_t hash_mpz,
    unsigned int hash_len
){
    // Recover hash = Signature^e mod n
    mpz_powm_sec(verified_hash, signature, e, n);

    printf("\n----------------------- VERIFICATION -----------------------\n");

    // Compare hash asal dengan recovered hash
    if(mpz_cmp(hash_mpz, verified_hash) == 0){
        printf("  Status         : VALID\n");
    }else{
        printf("  Status         : INVALID\n");
    }

    // Export recovered hash kepada byte array
    unsigned char recovered_bytes[EVP_MAX_MD_SIZE];
    size_t recovered_len = 0;

    mpz_export(recovered_bytes,
               &recovered_len,
               1,
               1,
               0,
               0,
               verified_hash);

    printf("  Recovered Hash : ");

    // Tambah leading zero jika perlu
    for(size_t i = recovered_len; i < hash_len; i++){
        printf("00");
    }

    for(size_t i = 0; i < recovered_len; i++){
        printf("%02x", recovered_bytes[i]);
    }

    printf("\n");
    printf("-------------------------------------------------------------\n");
}

//function untuk clear memory
void clear_memory(
    mpz_t p,
    mpz_t q,
    mpz_t n,
    mpz_t p_minus1,
    mpz_t q_minus1,
    mpz_t phi,
    mpz_t e,
    mpz_t d,
    mpz_t gcd_result,
    mpz_t message,
    mpz_t cipher,
    gmp_randstate_t state)
{
    mpz_clears(p, q, n, p_minus1, q_minus1, phi, e, d, gcd_result, message, cipher, NULL);
    gmp_randclear(state);
}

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

    printf("=========================================================\n");
    printf("                RSA KEY GENERATION\n");
    printf("=========================================================\n");

    while(keygen_success == 0){
        generate_random_prime(p, q, state);
        keygen_success = keygen(p, q, n, p_minus1, q_minus1, phi, e, d, gcd_result, state);

        if(keygen_success == 0){
            printf("  [!] Key generation failed, trying with new primes...\n\n");
        }
    }

    printing(n, e, d);

    printf("\nEnter a message to encrypt: ");
    fgets(user_input, sizeof(user_input), stdin);
    printf("User input: %s\n", user_input);

    message_hashing(user_input, hash, &hash_len);
    printf("SHA-256          : ");
    for (unsigned int i = 0; i < hash_len; i++){
        printf("%02x", hash[i]);
    }
    printf("\n");

    message_encryption(message, cipher, e, n, user_input);
    message_signation(hash, &hash_len, hash_mpz, signature, d, n);

    message_verification(verified_hash,signature,e,n,hash_mpz,hash_len);
    message_decryption(message, cipher, d, n);

    printf("\n=========================================================\n");
    printf("                        DONE\n");
    printf("=========================================================\n");

    clear_memory(p, q, n, p_minus1, q_minus1, phi, e, d, gcd_result, message, cipher, state);

    return 0;
}

//cuma sekarang ada 3 bug: 
//1. sometime keysize dia jadi 2047 kadang jadi 2048 //normal
//2. kalau userinput punya bit lebih dari 2048 then akan jadi error
//3. number bit of the message tak accurate,
//kalau hello sepatutnya 40 bit sebab hello = 5 bytes = 40 bits
//tapi system keluarkan 47 bits.


//tambah sign and verify guna RSA, boleh terus direct dalam satu session
//dapatkan jawapan e