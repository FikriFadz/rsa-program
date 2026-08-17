#Update Version 1.2

1. Variable dalam main function dulu bersepah dan dikemaskan menggunakan struct; Ref -> main.c: Line 10

Data-data yang digunakan kini dikumpulkan sekali so just panggil struct and point kan nak guna variable mana.

e.g => Kalau dulu (mpz_t message;) dah tukar jadi (Plaintext message;)

2. Keluarkan function convert SHA-256 value type ke mpz_t value type dari message_signature function. Untuk separatekan, setiap function ada fungsi dia tersendiri secara spesifik

3. keygen function sekarang accept 3 parameter sahaja, semua variable yang sebelum ni di-declare dalam main dah masuk dalam function yang diperlukan

4. Update random state pon masuk dalam function instead of main function yang initialize

5. Encryption dan Decryption sekarang guna struct instead of pass mpz_t; lebih senang faham (human-readable)

6. Conversion String to MPZ_T format now dah separate

Program Flow:


Program Structure: 

MAIN
 │
 ├── setup_state()
 │
 ├── init_struct()
 │
 ├── keygen()
 │     ├── generate_random_prime()
 │     ├── calculate n
 │     ├── calculate phi
 │     ├── generate e
 │     └── calculate d
 │
 ├── message_hashing()
 ├── hash_to_mpz()
 │
 ├── string_to_plaintext()
 ├── message_encryption()
 │
 ├── message_signature()
 ├── message_verification()
 │
 ├── message_decryption()
 ├── plaintext_to_string()
 │
 └── clear_memory()