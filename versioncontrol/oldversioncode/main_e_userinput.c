#include <stdio.h>
#include <gmp.h>
#include <time.h>
#include <string.h>
#include <stdlib.h>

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
    mpz_t n,
    mpz_t p_minus1,
    mpz_t q_minus1,
    mpz_t phi,
    mpz_t e,
    mpz_t d,
    mpz_t gcd_result,
    mpz_t e_convert)
{
    //carik nilai n guna formula n = p * q
    mpz_mul(n, p, q);
    
    //nak kira berapa banyak bit yang n pakai 
    //kenapa kena guna 2 sebab base 2 adalah binary
    //kalau guna 10 untuk case 2048 bit akan dapat
    //617 digit nombor
    size_t n_bits = mpz_sizeinbase(n, 2);
    gmp_printf("Number of bits in n: %zu\n\n", n_bits);

    //formula untuk kira Euler Totient phi(n) = (p - 1)(q - 1)
    mpz_sub_ui(p_minus1, p, 1); 
    mpz_sub_ui(q_minus1, q, 1);
    mpz_mul(phi, p_minus1, q_minus1);

    //set nilai e
    //mpz_set_ui(e, 65537);
    mpz_set(e, e_convert);
    gmp_printf("Public exponent e: %Zd\n\n", e);

    //function untuk kira gcd
    mpz_gcd(gcd_result, e, phi);

    //if statement untuk check kalau GCD != 1
    if(mpz_cmp_ui(gcd_result, 1) != 0){
        printf("e is not coprime with phi(n), need new primes.\n\n");
        return 0;
    }

    //function untuk carik private key
    int inv_exists = mpz_invert(d, e, phi);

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
    mpz_t n,
    mpz_t e,
    mpz_t d)
{
    printf("Public Key (n, e):\n");
    gmp_printf("%Zd%Zd\n\n", n, e);

    printf("Private Key (n, d):\n");
    gmp_printf("%Zd%Zd\n\n", n, d);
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
    gmp_printf("Number of bits in message: %zu\n\n", message_bits);

    //generate Ciphertext
    encrypt(cipher, message, e, n);
    gmp_printf("Ciphertext: %Zd\n\n", cipher);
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
    printf("Decrypted message: %s\n", decrypted_message);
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

    mpz_t p, q, n, p_minus1, q_minus1, phi, e, d, gcd_result, message, cipher, e_convert;
    mpz_inits(p, q, n, p_minus1, q_minus1, phi, e, d, gcd_result, message, cipher, e_convert, NULL);

    char user_input[1024];
    char e_userinput[1024];
    int keygen_success = 0;

    printf("Enter your exponent (e) value: ");
    fgets(e_userinput, sizeof(e_userinput), stdin);

    e_userinput[strcspn(e_userinput, "\n")] = '\0';

    if (mpz_set_str(e_convert, e_userinput, 10) != 0) {
        printf("Invalid exponent.\n");
        return 1;
    }

    while(keygen_success == 0){
        generate_random_prime(p, q, state);
        keygen_success = keygen(p, q, n, p_minus1, q_minus1, phi, e, d, gcd_result, e_convert);

        if(keygen_success == 0){
            printf("Key generation failed, trying with new primes...\n\n");
        }
    }

    printing(n, e, d);

    printf("Enter a message to encrypt: ");
    fgets(user_input, sizeof(user_input), stdin);

    message_encryption(message, cipher, e, n, user_input);
    message_decryption(message, cipher, d, n);
    clear_memory(p, q, n, p_minus1, q_minus1, phi, e, d, gcd_result, message, cipher, state);

    return 0;
}

//cuma sekarang ada 3 bug: 
//1. sometime keysize dia jadi 2047 kadang jadi 2048 //normal
//2. kalau userinput punya bit lebih dari 2048 then akan jadi error
//3. number bit of the message tak accurate,
//kalau hello sepatutnya 40 bit sebab hello = 5 bytes = 40 bits
//tapi system keluarkan 47 bits.