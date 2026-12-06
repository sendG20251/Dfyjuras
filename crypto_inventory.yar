/*
   crypto_inventory.yar  -  Cryptographic inventory ruleset for YARA 4.x
   Version 1.3 (2026-12-04)

   Purpose: find WHERE algorithms are implemented, configured or stored, to build a
   cryptographic inventory for post-quantum migration. These are inventory rules, not
   malware rules: a hit means "this file contains evidence of algorithm X".

   RULE NAME = CATEGORY_ALGORITHM_EVIDENCE. Group or filter your results on the first token:
     QV_    quantum-vulnerable public key (RSA, ECC, finite-field DH, DSA). Shor's algorithm
            breaks these. NIST IR 8547: deprecated after 2030, disallowed after 2035.
     PQC_   post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA) or PQ/hybrid support.
     WEAK_  classically weak (MD5, SHA-1, DES/3DES).
     SYM_   symmetric ciphers / hashes (AES, ChaCha20, SHA-2, SHA-3). Fine at 256-bit levels.
     LIB_   crypto library and version family.
     KEY_   private key file whose algorithm can't be read (encrypted PKCS#8, PKCS#12/PFX).
   Rules containing "_KEY_" are private key files; "_CERT_" are certificate files.

   KEY SAFETY: rules may MATCH private-key files (to report path + algorithm) but can never
   RETURN key material. Every string in every rule is a fixed public marker: constants,
   algorithm OIDs, PEM headers, names or version text. No regex spans key data, so even
   `yara -s` prints only those markers. Keep it that way when editing: never add strings
   with wildcards/jumps or regexes that could run into a key body.

   What a hit does and does not mean:
     * Constants/tables show an algorithm is IMPLEMENTED in the file, not that it is used or
       negotiated. A general-purpose library (OpenSSL, BoringSSL) will hit almost every rule.
     * Misses: tables generated at runtime or obfuscated, hardware offload (AES-NI-only code,
       HSM/TPM/KMS keys), most AVX2-reordered PQC tables, and Java/.NET bytecode that builds
       constants in code. Pair with TLS/SSH config checks, certificate inventory and
       source-code scanning.

   Standalone: no dependency on BigFix or any collection method.
   Suggested flags: yara -r -f -w -N -z 268435456 crypto_inventory.yar <dir>
   (recursive, fast mode, no warnings, don't follow symlinks, skip files > 256 MB)
*/

// Helper: compiled code only (PE/.NET, ELF incl. .o/.so, Mach-O, Java class/universal binary).
// Used by name/version rules so source code, headers and docs don't count as a library.
private rule IsExecutable
{
    condition:
        uint16(0) == 0x5A4D or
        uint32(0) == 0x464C457F or
        uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or
        uint32(0) == 0xCEFAEDFE or uint32(0) == 0xCFFAEDFE or
        uint32(0) == 0xBEBAFECA
}

// Helpers: DER private-key and PKCS#12 structures, recognised from header bytes in the
// condition only. They contain no printable key data.
private rule IsDerPkcs8      // SEQUENCE, INTEGER 0|1, SEQUENCE (AlgorithmIdentifier)
{
    condition:
        uint8(0) == 0x30 and filesize < 64KB and (
            (uint8(1) == 0x82 and uint16be(4) == 0x0201 and uint8(6) <= 0x01 and uint8(7) == 0x30) or
            (uint8(1) == 0x81 and uint16be(3) == 0x0201 and uint8(5) <= 0x01 and uint8(6) == 0x30) or
            (uint8(1) <  0x80 and uint16be(2) == 0x0201 and uint8(4) <= 0x01 and uint8(5) == 0x30))
}

private rule IsDerPkcs1Rsa   // SEQUENCE, INTEGER 0, INTEGER modulus
{
    condition:
        uint8(0) == 0x30 and filesize < 16KB and uint8(1) == 0x82 and
        uint32be(4) == 0x02010002 and (uint8(8) == 0x81 or uint8(8) == 0x82)
}

private rule IsDerSec1       // SEQUENCE, INTEGER 1, OCTET STRING (EC private key)
{
    condition:
        uint8(0) == 0x30 and filesize < 4KB and (
            (uint8(1) <  0x80 and uint32be(2) == 0x02010104) or
            (uint8(1) == 0x81 and uint32be(3) == 0x02010104))
}

private rule IsPkcs12        // SEQUENCE, INTEGER 3, ContentInfo(pkcs7-data)
{
    strings:
        $p7data = { 06 09 2A 86 48 86 F7 0D 01 07 01 }
    condition:
        uint8(0) == 0x30 and filesize < 2MB and (
            (uint8(1) == 0x82 and uint16be(4) == 0x0201 and uint8(6) == 0x03) or
            (uint8(1) == 0x83 and uint16be(5) == 0x0201 and uint8(7) == 0x03) or
            (uint8(1) == 0x80 and uint16be(2) == 0x0201 and uint8(4) == 0x03)) and
        $p7data in (0..32)
}

// =====================================================================================
//  QUANTUM-VULNERABLE PUBLIC-KEY CRYPTOGRAPHY
// =====================================================================================

rule QV_RSA_CODE
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "RSA"
        evidence = "PKCS#1 v1.5 DigestInfo prefixes used by RSA sign/verify code; Go crypto/rsa symbols"
    strings:
        $di_sha1   = { 30 21 30 09 06 05 2B 0E 03 02 1A 05 00 04 14 }
        $di_sha256 = { 30 31 30 0D 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20 }
        $di_sha384 = { 30 41 30 0D 06 09 60 86 48 01 65 03 04 02 02 05 00 04 30 }
        $di_sha512 = { 30 51 30 0D 06 09 60 86 48 01 65 03 04 02 03 05 00 04 40 }
        $go_rsa    = "crypto/rsa.SignPKCS1v15"
        $go_rsa2   = "crypto/rsa.(*PrivateKey)"
    condition:
        not IsPkcs12 and (any of ($di_*) or (IsExecutable and any of ($go_*)))
}

rule QV_RSA_OID
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "RSA"
        evidence = "DER-encoded RSA algorithm OIDs (embedded certificates/keys, DER files)"
    strings:
        // rsaEncryption, md5/sha1WithRSA, RSASSA-PSS, sha256/384/512/224WithRSA
        $oid = { 06 09 2A 86 48 86 F7 0D 01 01 ( 01 | 04 | 05 | 0A | 0B | 0C | 0D | 0E ) }
    condition:
        $oid
}

rule QV_ECC_P256
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "ECC NIST P-256 (secp256r1/prime256v1)"
        evidence = "generator Gx / coefficient b (big-endian, hex text, 64-bit limb) or SPKI OID"
    strings:
        $gx_be  = { 6B 17 D1 F2 E1 2C 42 47 F8 BC E6 E5 63 A4 40 F2 }
        $b_be   = { 5A C6 35 D8 AA 3A 93 E7 B3 EB BD 55 76 98 86 BC }
        $gx_hex = "6B17D1F2E12C4247F8BCE6E563A440F2" nocase
        $gx_le  = { 96 C2 98 D8 45 39 A1 F4 }
        $spki   = { 06 07 2A 86 48 CE 3D 02 01 06 08 2A 86 48 CE 3D 03 01 07 }
    condition:
        any of them
}

rule QV_ECC_P384
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "ECC NIST P-384 (secp384r1)"
        evidence = "generator Gx / coefficient b (big-endian, hex text, 64-bit limb) or SPKI OID"
    strings:
        $gx_be  = { AA 87 CA 22 BE 8B 05 37 8E B1 C7 1E F3 20 AD 74 }
        $b_be   = { B3 31 2F A7 E2 3E E7 E4 98 8E 05 6B E3 F8 2D 19 }
        $gx_hex = "AA87CA22BE8B05378EB1C71EF320AD74" nocase
        $gx_le  = { B7 0A 76 72 38 5E 54 3A }
        $spki   = { 06 07 2A 86 48 CE 3D 02 01 06 05 2B 81 04 00 22 }
    condition:
        any of them
}

rule QV_ECC_P521
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "ECC NIST P-521 (secp521r1)"
        evidence = "generator Gx / coefficient b (big-endian, hex text, 64-bit limb) or SPKI OID"
    strings:
        $gx_be  = { C6 85 8E 06 B7 04 04 E9 CD 9E 3E CB 66 23 95 B4 }
        $b_be   = { 51 95 3E B9 61 8E 1C 9A 1F 92 9A 21 A0 B6 85 40 }
        $gx_hex = "C6858E06B70404E9CD9E3ECB662395B4" nocase
        $gx_le  = { 66 BD E5 C2 31 7E 7E F9 }
        $spki   = { 06 07 2A 86 48 CE 3D 02 01 06 05 2B 81 04 00 23 }
    condition:
        any of them
}

rule QV_ECC_SECP256K1
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "ECC secp256k1 (Bitcoin/Ethereum curve)"
        evidence = "generator Gx (big-endian, hex text, 64-bit limb) or SPKI OID"
    strings:
        $gx_be  = { 79 BE 66 7E F9 DC BB AC 55 A0 62 95 CE 87 0B 07 }
        $gx_hex = "79BE667EF9DCBBAC55A06295CE870B07" nocase
        $gx_le  = { 98 17 F8 16 5B 81 F2 59 }
        $spki   = { 06 07 2A 86 48 CE 3D 02 01 06 05 2B 81 04 00 0A }
    condition:
        any of them
}

rule QV_ECC_25519
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "Curve25519 / Ed25519 / X25519 (and X448/Ed448 OIDs)"
        evidence = "Edwards d constant (ref10 int32, 51-bit limbs, raw bytes) or SPKI OIDs"
    strings:
        $d_ref10 = { B6 78 59 FF 85 72 D3 00 BD 6E 15 FF 0F 0A 6A 00 }
        $d_51    = { A3 78 59 13 CA 4D 03 00 BD 6E 15 3B 28 A8 01 00 }
        $d_le    = { A3 78 59 13 CA 4D EB 75 AB D8 41 41 4D 0A 70 00 }
        $d_be    = { 52 03 6C EE 2B 6F FE 73 8C C7 40 79 77 79 E8 98 }
        $spki    = { 30 05 06 03 2B 65 ( 6E | 6F | 70 | 71 ) }
    condition:
        any of them
}

rule QV_ECC_OID
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "ECC (generic: id-ecPublicKey, ECDSA signature OIDs)"
        evidence = "DER-encoded EC public key / ECDSA OIDs (embedded certificates/keys, DER files)"
    strings:
        $ecpub  = { 06 07 2A 86 48 CE 3D 02 01 }
        $ecdsa  = { 06 08 2A 86 48 CE 3D 04 03 ( 01 | 02 | 03 | 04 ) }
    condition:
        any of them
}

rule QV_DH_MODP
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "Finite-field DH, RFC 2409/3526 MODP groups (incl. group 14)"
        evidence = "prime high-order bytes (big-endian, hex text, little-endian 64-bit limbs)"
    strings:
        $be  = { FF FF FF FF FF FF FF FF C9 0F DA A2 21 68 C2 34 C4 C6 62 8B 80 DC 1C D1 }
        $hex = "C90FDAA22168C234C4C6628B80DC1CD1" nocase
        $le  = { D1 1C DC 80 8B 62 C6 C4 34 C2 68 21 A2 DA 0F C9 FF FF FF FF FF FF FF FF }
    condition:
        any of them
}

rule QV_DH_FFDHE
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "Finite-field DH, RFC 7919 FFDHE groups (TLS)"
        evidence = "prime high-order bytes (big-endian, hex text, little-endian 64-bit limbs)"
    strings:
        $be  = { FF FF FF FF FF FF FF FF AD F8 54 58 A2 BB 4A 9A AF DC 56 20 27 3D 3C F1 }
        $hex = "ADF85458A2BB4A9AAFDC5620273D3CF1" nocase
        $le  = { F1 3C 3D 27 20 56 DC AF 9A 4A BB A2 58 54 F8 AD FF FF FF FF FF FF FF FF }
    condition:
        any of them
}

rule QV_DSA_OID
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "DSA"
        evidence = "DER-encoded DSA OID"
    strings:
        $oid = { 06 07 2A 86 48 CE 38 04 ( 01 | 03 ) }
    condition:
        $oid
}

rule QV_SSH_ALGORITHMS
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "SSH classical host-key / key-exchange algorithms"
        evidence = "SSH algorithm names (ssh binaries, authorized_keys, known_hosts, sshd_config)"
    strings:
        $k1 = "ssh-rsa" ascii wide
        $k2 = "ecdsa-sha2-nistp" ascii wide
        $k3 = "ssh-ed25519" ascii wide
        $k4 = "ssh-dss" ascii wide
        $x1 = "curve25519-sha256" ascii wide
        $x2 = "ecdh-sha2-nistp" ascii wide
        $x3 = "diffie-hellman-group" ascii wide
    condition:
        any of them
}

// ---------- Certificates on disk (PEM: algorithm read through base64) ----------

rule QV_CERT_RSA
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "RSA certificate (PEM)"
        evidence = "PEM certificate whose base64 contains RSA algorithm OIDs"
    strings:
        $hdr = "-----BEGIN CERTIFICATE-----"
        $rsa = "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01" base64
        $pss = "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0A" base64
    condition:
        filesize < 2MB and $hdr and ($rsa or $pss)
}

rule QV_CERT_ECC
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "ECC certificate (PEM: ECDSA, Ed25519, Ed448)"
        evidence = "PEM certificate whose base64 contains EC/EdDSA algorithm OIDs"
    strings:
        $hdr   = "-----BEGIN CERTIFICATE-----"
        $ec    = "\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01" base64
        $ed    = "\x30\x05\x06\x03\x2B\x65\x70" base64
        $ed448 = "\x30\x05\x06\x03\x2B\x65\x71" base64
    condition:
        filesize < 2MB and $hdr and any of ($ec, $ed, $ed448)
}

// ---------- Private keys on disk ----------
// Reports WHERE a key file is and its algorithm. Every string below is a fixed public marker
// (PEM header, algorithm OID, key-type name), so no match - even printed with -s - can
// contain key material. Executables are excluded (libraries embed PEM header text).

rule QV_KEY_RSA_PRIVATE
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "RSA private key"
        evidence = "PKCS#1 PEM header, or PKCS#8 PEM with RSA OID in base64"
    strings:
        $pkcs1 = "-----BEGIN RSA PRIVATE KEY-----"
        $pkcs8 = "-----BEGIN PRIVATE KEY-----"
        $rsa   = "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01" base64
        $pss   = "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0A" base64
    condition:
        not IsExecutable and filesize < 1MB and ($pkcs1 or ($pkcs8 and ($rsa or $pss)))
}

rule QV_KEY_EC_PRIVATE
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "EC / EdDSA / X25519 private key"
        evidence = "SEC1 PEM header, or PKCS#8 PEM with EC/Ed/X OIDs in base64"
    strings:
        $sec1   = "-----BEGIN EC PRIVATE KEY-----"
        $pkcs8  = "-----BEGIN PRIVATE KEY-----"
        $ec     = "\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01" base64
        $ed     = "\x30\x05\x06\x03\x2B\x65\x70" base64
        $x25519 = "\x30\x05\x06\x03\x2B\x65\x6E" base64
        $ed448  = "\x30\x05\x06\x03\x2B\x65\x71" base64
    condition:
        not IsExecutable and filesize < 1MB and ($sec1 or ($pkcs8 and any of ($ec, $ed, $x25519, $ed448)))
}

rule QV_KEY_DSA_PRIVATE
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "DSA private key"
        evidence = "DSA PEM header, or PKCS#8 PEM with DSA OID in base64"
    strings:
        $h     = "-----BEGIN DSA PRIVATE KEY-----"
        $pkcs8 = "-----BEGIN PRIVATE KEY-----"
        $dsa   = "\x06\x07\x2A\x86\x48\xCE\x38\x04\x01" base64
    condition:
        not IsExecutable and filesize < 1MB and ($h or ($pkcs8 and $dsa))
}

rule QV_KEY_OPENSSH_PRIVATE
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "OpenSSH private key (RSA/ECDSA/Ed25519/DSA)"
        evidence = "openssh-key-v1 PEM with the (unencrypted) key-type string in base64"
    strings:
        $hdr = "-----BEGIN OPENSSH PRIVATE KEY-----"
        $t1  = "ssh-rsa" base64
        $t2  = "ecdsa-sha2-nistp" base64
        $t3  = "ssh-ed25519" base64
        $t4  = "ssh-dss" base64
    condition:
        not IsExecutable and filesize < 1MB and $hdr and any of ($t*)
}

rule QV_KEY_PUTTY_PRIVATE
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "PuTTY private key (.ppk)"
        evidence = "PuTTY key header naming a classical key type"
    strings:
        $h = /PuTTY-User-Key-File-[23]: (ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp)/
    condition:
        not IsExecutable and filesize < 1MB and $h
}

rule QV_KEY_DER_PRIVATE
{
    meta:
        category = "quantum-vulnerable"
        algorithm = "RSA / EC / EdDSA / DSA private key (binary DER)"
        evidence = "DER structure (PKCS#1, SEC1, or PKCS#8 with a classical algorithm OID)"
    strings:
        $rsa = { 06 09 2A 86 48 86 F7 0D 01 01 ( 01 | 0A ) }
        $ec  = { 06 07 2A 86 48 CE 3D 02 01 }
        $ed  = { 06 03 2B 65 ( 6E | 6F | 70 | 71 ) }
        $dsa = { 06 07 2A 86 48 CE 38 04 01 }
    condition:
        not IsExecutable and (IsDerPkcs1Rsa or IsDerSec1 or (IsDerPkcs8 and any of them))
}

rule PQC_KEY_PRIVATE
{
    meta:
        category = "pqc"
        algorithm = "ML-DSA / SLH-DSA / ML-KEM private key"
        evidence = "PKCS#8 (PEM or DER) whose algorithm OID is in the NIST ML-DSA/SLH-DSA or ML-KEM arc"
    strings:
        $pkcs8   = "-----BEGIN PRIVATE KEY-----"
        $b64_sig = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03" base64
        $b64_kem = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04" base64
        $der     = { 06 09 60 86 48 01 65 03 04 ( 03 | 04 ) }
    condition:
        not IsExecutable and (
            (filesize < 1MB and $pkcs8 and ($b64_sig or $b64_kem)) or
            (IsDerPkcs8 and $der))
}

rule KEY_PKCS12_CONTAINER
{
    meta:
        category = "private-key"
        algorithm = "unknown (PKCS#12 / PFX bundle - normally a private key plus its certificate chain)"
        evidence = "PKCS#12 DER structure; contents are encrypted and not read"
    condition:
        not IsExecutable and IsPkcs12
}

rule KEY_JAVA_KEYSTORE
{
    meta:
        category = "private-key"
        algorithm = "unknown (Java JKS/JCEKS keystore: private keys and/or trusted certificates)"
        evidence = "JKS (FEEDFEED) or JCEKS (CECECECE) magic; contents are not read. JDK 'cacerts' files are truststores (no private keys): filter them in your reporting"
    condition:
        not IsExecutable and filesize < 16MB and (uint32be(0) == 0xFEEDFEED or uint32be(0) == 0xCECECECE)
}

rule KEY_ENCRYPTED_PRIVATE
{
    meta:
        category = "private-key"
        algorithm = "unknown (encrypted PKCS#8 / OpenSSH key)"
        evidence = "encrypted private key container; algorithm not readable"
    strings:
        $p8 = "-----BEGIN ENCRYPTED PRIVATE KEY-----"
    condition:
        not IsExecutable and filesize < 1MB and $p8
}

// =====================================================================================
//  POST-QUANTUM CRYPTOGRAPHY
// =====================================================================================

rule PQC_MLKEM_NTT
{
    meta:
        category = "pqc"
        algorithm = "ML-KEM (FIPS 203) / Kyber"
        evidence = "NTT zeta table, entries 1-8 (q=3329, zeta=17) in plain, signed-Montgomery and unsigned-Montgomery int16 form"
    strings:
        $plain  = { C1 06 14 0A D9 0C 52 0A 76 02 69 07 50 03 26 04 }
        $mont_s = { 0A FD 99 FE 13 FA D5 05 8E 05 1F 01 CA 00 55 FF }
        $mont_u = { 0B 0A 9A 0B 14 07 D5 05 8E 05 1F 01 CA 00 56 0C }
        $go     = "crypto/internal/fips140/mlkem"
    condition:
        any of ($plain, $mont_s, $mont_u) or (IsExecutable and $go)
}

rule PQC_MLDSA_NTT
{
    meta:
        category = "pqc"
        algorithm = "ML-DSA (FIPS 204) / Dilithium"
        evidence = "NTT zeta table, entries 1-4 (q=8380417, zeta=1753) in plain, signed-Montgomery and unsigned-Montgomery int32 form"
    strings:
        $plain  = { 02 5E 49 00 67 75 39 00 69 65 39 00 2B 06 4F 00 }
        $mont_s = { F7 64 00 00 02 31 D8 FF 03 15 F8 FF 44 9E 03 00 }
        $mont_u = { F7 64 00 00 03 11 58 00 04 F5 77 00 44 9E 03 00 }
        $go     = "crypto/internal/fips140/mldsa"
    condition:
        any of ($plain, $mont_s, $mont_u) or (IsExecutable and $go)
}

rule PQC_MLKEM_OID
{
    meta:
        category = "pqc"
        algorithm = "ML-KEM"
        evidence = "DER or base64 ML-KEM-512/768/1024 OIDs (certificates, keys)"
    strings:
        $der = { 06 09 60 86 48 01 65 03 04 04 ( 01 | 02 | 03 ) }
        $b1  = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x01" base64
        $b2  = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x02" base64
        $b3  = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x03" base64
    condition:
        $der or (filesize < 2MB and any of ($b*))
}

rule PQC_MLDSA_OID
{
    meta:
        category = "pqc"
        algorithm = "ML-DSA"
        evidence = "DER or base64 ML-DSA-44/65/87 OIDs (certificates, keys)"
    strings:
        $der = { 06 09 60 86 48 01 65 03 04 03 ( 11 | 12 | 13 ) }
        $b1  = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11" base64
        $b2  = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12" base64
        $b3  = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13" base64
    condition:
        $der or (filesize < 2MB and any of ($b*))
}

rule PQC_SLHDSA_OID
{
    meta:
        category = "pqc"
        algorithm = "SLH-DSA (FIPS 205, hash-based)"
        evidence = "DER or base64 SLH-DSA OIDs (2.16.840.1.101.3.4.3.20-31)"
    strings:
        $der = { 06 09 60 86 48 01 65 03 04 03 ( 14 | 15 | 16 | 17 | 18 | 19 | 1A | 1B | 1C | 1D | 1E | 1F ) }
        $b14 = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x14" base64
        $b15 = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x15" base64
        $b16 = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x16" base64
        $b17 = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x17" base64
        $b18 = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x18" base64
        $b19 = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x19" base64
        $b1A = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1A" base64
        $b1B = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1B" base64
        $b1C = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1C" base64
        $b1D = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1D" base64
        $b1E = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1E" base64
        $b1F = "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1F" base64
    condition:
        $der or (filesize < 2MB and any of ($b*))
}

rule PQC_KEM_NAMES
{
    meta:
        category = "pqc"
        algorithm = "ML-KEM / hybrid TLS groups (support present)"
        evidence = "algorithm and TLS group names; shows support, not use"
    strings:
        $n1 = "ML-KEM-512" ascii wide
        $n2 = "ML-KEM-768" ascii wide
        $n3 = "ML-KEM-1024" ascii wide
        $n4 = "X25519MLKEM768" ascii wide nocase
        $n5 = "SecP256r1MLKEM768" ascii wide nocase
        $n6 = "SecP384r1MLKEM1024" ascii wide nocase
        $n7 = "X25519Kyber768" ascii wide nocase
    condition:
        IsExecutable and any of them
}

rule PQC_SIG_NAMES
{
    meta:
        category = "pqc"
        algorithm = "ML-DSA / SLH-DSA / FN-DSA (support present)"
        evidence = "algorithm names; shows support, not use"
    strings:
        $n1 = "ML-DSA-44" ascii wide
        $n2 = "ML-DSA-65" ascii wide
        $n3 = "ML-DSA-87" ascii wide
        $n4 = /SLH-DSA-SHA(2|KE)-(128|192|256)[sf]/ ascii wide
        $n5 = "FN-DSA-512" ascii wide
        $n6 = "FN-DSA-1024" ascii wide
    condition:
        IsExecutable and any of them
}

rule PQC_SSH_HYBRID_KEX
{
    meta:
        category = "pqc"
        algorithm = "SSH post-quantum hybrid key exchange"
        evidence = "mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512 (OpenSSH 9.0+)"
    strings:
        $m = "mlkem768x25519-sha256" ascii wide
        $s = "sntrup761x25519-sha512" ascii wide
    condition:
        any of them
}

// =====================================================================================
//  CLASSICALLY WEAK
// =====================================================================================

rule WEAK_MD5
{
    meta:
        category = "weak"
        algorithm = "MD5"
        evidence = "MD5 sine-table constants T1-T8 (table or immediates)"
    strings:
        $t1 = { 78 A4 6A D7 }
        $t2 = { 56 B7 C7 E8 }
        $t3 = { DB 70 20 24 }
        $t4 = { EE CE BD C1 }
        $t5 = { AF 0F 7C F5 }
        $t6 = { 2A C6 87 47 }
        $t7 = { 13 46 30 A8 }
        $t8 = { 01 95 46 FD }
    condition:
        5 of them
}

rule WEAK_SHA1
{
    meta:
        category = "weak"
        algorithm = "SHA-1"
        evidence = "SHA-1 round constants and H4 initial value (table or immediates)"
    strings:
        $k1 = { 99 79 82 5A }
        $k2 = { A1 EB D9 6E }
        $k3 = { DC BC 1B 8F }
        $k4 = { D6 C1 62 CA }
        $h4 = { F0 E1 D2 C3 }
    condition:
        4 of them
}

rule WEAK_DES
{
    meta:
        category = "weak"
        algorithm = "DES / 3DES"
        evidence = "DES PC-1 table, S-box 1 (byte tables) or SSLeay-style SPtrans table"
    strings:
        $pc1 = { 39 31 29 21 19 11 09 01 3A 32 2A 22 1A 12 0A 02 }
        $s1  = { 0E 04 0D 01 02 0F 0B 08 03 0A 06 0C 05 09 00 07 }
        // OpenSSL/LibreSSL/BoringSSL DES_SPtrans[0][0..3] (32-bit little-endian)
        $spt = { 00 08 08 02 00 00 08 00 02 00 00 02 02 08 08 02 }
    condition:
        any of them
}

// =====================================================================================
//  SYMMETRIC CIPHERS AND HASHES (quantum-resistant at adequate key / output sizes)
// =====================================================================================

rule SYM_AES
{
    meta:
        category = "symmetric"
        algorithm = "AES"
        evidence = "AES S-box, inverse S-box or T-table (Te0)"
    strings:
        $sbox  = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
        $isbox = { 52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB }
        $te0   = { A5 63 63 C6 84 7C 7C F8 99 77 77 EE 8D 7B 7B F6 }
    condition:
        any of them
}

rule SYM_CHACHA20
{
    meta:
        category = "symmetric"
        algorithm = "ChaCha20 / Salsa20"
        evidence = "sigma constant 'expand 32-byte k'"
    strings:
        $sigma = "expand 32-byte k"
    condition:
        $sigma
}

rule SYM_SHA2_256
{
    meta:
        category = "symmetric"
        algorithm = "SHA-224 / SHA-256"
        evidence = "first four round constants K0-K3 (32-bit little-endian)"
    strings:
        $k = { 98 2F 8A 42 91 44 37 71 CF FB C0 B5 A5 DB B5 E9 }
    condition:
        $k
}

rule SYM_SHA2_512
{
    meta:
        category = "symmetric"
        algorithm = "SHA-384 / SHA-512"
        evidence = "first two round constants K0-K1 (64-bit little-endian)"
    strings:
        $k = { 22 AE 28 D7 98 2F 8A 42 CD 65 EF 23 91 44 37 71 }
    condition:
        $k
}

rule SYM_SHA3_KECCAK
{
    meta:
        category = "symmetric"
        algorithm = "SHA-3 / SHAKE (Keccak)"
        evidence = "Keccak-f round constants RC1-RC3 (64-bit little-endian)"
    strings:
        $rc = { 82 80 00 00 00 00 00 00 8A 80 00 00 00 00 00 80 00 80 00 80 00 00 00 80 }
    condition:
        $rc
}

// =====================================================================================
//  CRYPTO LIBRARIES (version family decides PQC capability)
// =====================================================================================

rule LIB_OPENSSL_1_X
{
    meta:
        category = "library"
        algorithm = "OpenSSL 1.0.x / 1.1.x (end of life, no PQC)"
    strings:
        $v = /OpenSSL 1\.[01]\.[0-9][a-z]{0,2}(-fips)? {1,2}[0-9]{1,2} [A-Z][a-z]{2} 20[0-9]{2}/
    condition:
        IsExecutable and ($v)
}

rule LIB_OPENSSL_3_0_TO_3_4
{
    meta:
        category = "library"
        algorithm = "OpenSSL 3.0-3.4 (no built-in ML-KEM/ML-DSA)"
    strings:
        $v = /OpenSSL 3\.[0-4]\.[0-9]{1,2}[a-z]?(-fips)? {1,2}[0-9]{1,2} [A-Z][a-z]{2} 20[0-9]{2}/
    condition:
        IsExecutable and ($v)
}

rule LIB_OPENSSL_3_5_PLUS
{
    meta:
        category = "library"
        algorithm = "OpenSSL 3.5+ / 4.x (built-in ML-KEM, ML-DSA, SLH-DSA)"
    strings:
        $v = /OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9]\.[0-9]{1,2})\.[0-9]{1,2}[a-z]?(-fips)? {1,2}[0-9]{1,2} [A-Z][a-z]{2} 20[0-9]{2}/
    condition:
        IsExecutable and ($v)
}

rule LIB_BORINGSSL
{
    meta:
        category = "library"
        algorithm = "BoringSSL / AWS-LC"
    strings:
        $a = "(compatible; BoringSSL)"
        $b = "AWS-LC"
    condition:
        IsExecutable and (any of them)
}

rule LIB_LIBRESSL
{
    meta:
        category = "library"
        algorithm = "LibreSSL"
    strings:
        $v = /LibreSSL [0-9]\.[0-9]{1,2}\.[0-9]{1,2}/
    condition:
        IsExecutable and ($v)
}

rule LIB_WOLFSSL
{
    meta:
        category = "library"
        algorithm = "wolfSSL / wolfCrypt"
    strings:
        $a = "wolfSSL_CTX_new"
        $b = "wc_InitRsaKey"
    condition:
        IsExecutable and (any of them)
}

rule LIB_MBEDTLS
{
    meta:
        category = "library"
        algorithm = "Mbed TLS"
    strings:
        $v = /[Mm]bed ?TLS [0-9]\.[0-9]{1,2}\.[0-9]{1,2}/
        $f = "mbedtls_ssl_handshake"
    condition:
        IsExecutable and (any of them)
}

rule LIB_GNUTLS
{
    meta:
        category = "library"
        algorithm = "GnuTLS"
    strings:
        $f = "gnutls_handshake"
    condition:
        IsExecutable and ($f)
}

rule LIB_NSS
{
    meta:
        category = "library"
        algorithm = "Mozilla NSS"
    strings:
        $f = "NSS_InitContext"
        $g = "PK11_GenerateKeyPair"
    condition:
        IsExecutable and (any of them)
}

rule LIB_LIBGCRYPT
{
    meta:
        category = "library"
        algorithm = "Libgcrypt"
    strings:
        $f = "gcry_pk_sign"
        $g = "gcry_cipher_open"
    condition:
        IsExecutable and (any of them)
}

rule LIB_BOUNCYCASTLE
{
    meta:
        category = "library"
        algorithm = "Bouncy Castle (Java / .NET)"
    strings:
        $j = "org/bouncycastle/"
        $n = "Org.BouncyCastle" ascii wide
    condition:
        ($j and (uint32(0) == 0x04034B50 or uint32(0) == 0xBEBAFECA)) or ($n and uint16(0) == 0x5A4D)
}

rule LIB_LIBOQS
{
    meta:
        category = "library"
        algorithm = "liboqs (Open Quantum Safe)"
    strings:
        $a = "OQS_KEM_new"
        $b = "OQS_SIG_new"
    condition:
        IsExecutable and (any of them)
}

rule LIB_GO_CRYPTO
{
    meta:
        category = "library"
        algorithm = "Go standard crypto (statically linked)"
    strings:
        $a = "crypto/internal/fips140"
        $b = "crypto/tls.(*Conn)"
    condition:
        IsExecutable and (any of them)
}
