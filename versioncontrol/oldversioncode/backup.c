#include <stdio.h>
#include <gmp.h>
#include <time.h>
#include <string.h>
#include <stdlib.h>
#define LINE "========================================================================================================================"

// =====================================================
// TERMINAL DESIGN FUNCTIONS
// =====================================================
void print_banner()
{
    printf("\n");
    printf(LINE "\n");

    printf("   ██████╗ ███████╗ █████╗      ██████╗██████╗ ██╗   ██╗██████╗ ████████╗ ██████╗\n");
    printf("   ██╔══██╗██╔════╝██╔══██╗    ██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗╚══██╔══╝██╔═══██╗\n");
    printf("   ██████╔╝███████╗███████║    ██║     ██████╔╝ ╚████╔╝ ██████╔╝   ██║   ██║   ██║\n");
    printf("   ██╔══██╗╚════██║██╔══██║    ██║     ██╔══██╗  ╚██╔╝  ██╔═══╝    ██║   ██║   ██║\n");
    printf("   ██║  ██║███████║██║  ██║    ╚██████╗██║  ██║   ██║   ██║        ██║   ╚██████╔╝\n");
    printf("   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝     ╚═════╝╚═╝  ╚═╝   ╚═╝   ╚═╝        ╚═╝    ╚═════╝\n");


    printf("\n");
    printf("                     RSA Encryption & Decryption using GMP Library\n");

    printf(LINE "\n\n");
}

void print_section(char *title)
{
    printf("\n");
    printf("------------------------------------------------------------\n");
    printf(" %s\n", title);
    printf("------------------------------------------------------------\n\n");
}

void success(char *msg)
{
    printf("[SUCCESS] %s\n", msg);
}

void error_msg(char *msg)
{
    printf("[ERROR] %s\n", msg);
}

// =====================================================
// RSA ENCRYPTION / DECRYPTION
// =====================================================

void encrypt(
    mpz_t cipher,
    mpz_t message,
    mpz_t e,
    mpz_t n)
{
    mpz_powm_sec(cipher, message, e, n);
}

void decrypt(
    mpz_t message,
    mpz_t cipher,
    mpz_t d,
    mpz_t n)
{
    mpz_powm_sec(message, cipher, d, n);
}

// =====================================================
// PRIME GENERATION
// =====================================================

void generate_random_prime(
    mpz_t p,
    mpz_t q,
    gmp_randstate_t state)
{
    print_section("Generating Random 1024-bit Prime Numbers");
    mpz_urandomb(p,state,1024);
    mpz_setbit(p,1023);
    mpz_nextprime(p,p);
    mpz_urandomb(q,state,1024);
    mpz_setbit(q,1023);
    mpz_nextprime(q,q);
    gmp_printf("Prime p:\n%Zd\n\n",p);
    gmp_printf("Prime q:\n%Zd\n\n",q);


}

// =====================================================
// RSA KEY GENERATION
// =====================================================

int keygen(
    mpz_t p,
    mpz_t q,
    mpz_t n,
    mpz_t p_minus1,
    mpz_t q_minus1,
    mpz_t phi,
    mpz_t e,
    mpz_t d,
    mpz_t gcd_result)
{
    print_section("RSA Key Generation");
    // n = p*q
    mpz_mul(n,p,q);
    size_t n_bits = mpz_sizeinbase(n,2);
    printf("Key Size : %zu bits\n\n",n_bits);
    // phi(n)
    mpz_sub_ui(p_minus1,p,1);
    mpz_sub_ui(q_minus1,q,1);
    mpz_mul(phi,p_minus1,q_minus1);
    mpz_set_ui(e,25);
    gmp_printf("Public Exponent (e): %Zd\n\n",e);
    mpz_gcd(gcd_result,e,phi);
    if(mpz_cmp_ui(gcd_result,1)!=0)
    {
        error_msg("e is not coprime with phi(n)");
        return 0;
    }
    if(mpz_invert(d,e,phi)==0)
    {
        error_msg("Modular inverse does not exist");
        return 0;
    }
    success("RSA Key Pair Successfully Generated");
    return 1;
}

// =====================================================
// DISPLAY RSA KEYS
// =====================================================

void printing(
    mpz_t n,
    mpz_t e,
    mpz_t d)
{
    print_section("RSA Keys");
    printf("PUBLIC KEY\n");
    printf("----------\n");
    gmp_printf("n = %Zd\n\n",n);
    gmp_printf("e = %Zd\n\n",e);
    printf("PRIVATE KEY\n");
    printf("-----------\n");
    gmp_printf("n = %Zd\n\n",n);
    gmp_printf("d = %Zd\n\n",d);
}

// =====================================================
// ENCRYPT MESSAGE
// =====================================================

void message_encryption(
    mpz_t message,
    mpz_t cipher,
    mpz_t e,
    mpz_t n,
    char *user_input)
{
    print_section("Encryption");
    printf("Original Message:\n");
    printf("%s\n\n",user_input);
    /*
        Convert ASCII string into integer
        Example:
        "ABC"
        ASCII:
        A = 65
        B = 66
        C = 67
        become one big integer
    */
    mpz_import(
        message,
        strlen(user_input),
        1,
        sizeof(char),
        0,
        0,
        user_input
    );
    size_t message_bits = mpz_sizeinbase(message,2);
    gmp_printf("Message as Integer:\n%Zd\n\n",message);
    printf("Message Size : %zu bits\n\n",message_bits);
    encrypt(
        cipher,
        message,
        e,
        n
    );
    gmp_printf(
        "Ciphertext:\n%Zd\n\n",
        cipher
    );
    success("Encryption Completed");
}

// =====================================================
// DECRYPT MESSAGE
// =====================================================

void message_decryption(
    mpz_t message,
    mpz_t cipher,
    mpz_t d,
    mpz_t n)
{
    print_section("Decryption");
    decrypt(
        message,
        cipher,
        d,
        n
    );
    gmp_printf(
        "Recovered Integer:\n%Zd\n\n",
        message
    );
    size_t count;
    char decrypted_message[1024];
    mpz_export(
        decrypted_message,
        &count,
        1,
        sizeof(char),
        0,
        0,
        message
    );
    decrypted_message[count]='\0';
    printf(
        "Recovered Plaintext:\n%s\n\n",
        decrypted_message
    );
    success("Decryption Completed");
}

// =====================================================
// CLEAR MEMORY
// =====================================================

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
    mpz_clears(
        p,
        q,
        n,
        p_minus1,
        q_minus1,
        phi,
        e,
        d,
        gcd_result,
        message,
        cipher,
        NULL
    );
    gmp_randclear(state);
}

// =====================================================
// MAIN FUNCTION
// =====================================================

int main()
{
    print_banner();
    gmp_randstate_t state;
    gmp_randinit_mt(state);
    gmp_randseed_ui(
        state,
        time(NULL)
    );
    mpz_t p;
    mpz_t q;
    mpz_t n;
    mpz_t p_minus1;
    mpz_t q_minus1;
    mpz_t phi;
    mpz_t e;
    mpz_t d;
    mpz_t gcd_result;
    mpz_t message;
    mpz_t cipher;
    mpz_inits(
        p,
        q,
        n,
        p_minus1,
        q_minus1,
        phi,
        e,
        d,
        gcd_result,
        message,
        cipher,
        NULL
    );
    char user_input[1024];
    int keygen_success = 0;
    // =============================
    // GENERATE KEYS
    // =============================
    while(keygen_success == 0)
    {
        generate_random_prime(
            p,
            q,
            state
        );
        keygen_success = keygen(
            p,
            q,
            n,
            p_minus1,
            q_minus1,
            phi,
            e,
            d,
            gcd_result
        );
        if(keygen_success == 0)
        {
            printf("\nKey generation failed, trying new primes...\n\n");
        }
    }
    printing(
        n,
        e,
        d
    );
    // =============================
    // USER INPUT
    // =============================
    print_section("User Input");
    printf(
        "Enter plaintext message : "
    );
    fgets(
        user_input,
        sizeof(user_input),
        stdin
    );

    // =============================
    // ENCRYPTION
    // =============================
    
    message_encryption(
        message,
        cipher,
        e,
        n,
        user_input
    );

    // =============================
    // DECRYPTION
    // =============================

    message_decryption(
        message,
        cipher,
        d,
        n
    );

    // =============================
    // CLEAN MEMORY
    // =============================

    print_section("Program Finished");

    success("All sensitive memory has been cleared.");

    clear_memory(p,q,n,p_minus1,q_minus1,phi,e,d,gcd_result,message,cipher,state);

    printf("\nThank you for using the RSA Demonstration Program.\n\n");
    return 0;
}