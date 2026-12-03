<?php
declare(strict_types=1);

namespace App\Security;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use phpseclib3\Crypt\{RSA, TripleDES};

final class Crypto
{
    private const CIPHER = 'aes-128-ecb';

    public function legacyToken(string $user): string
    {
        return md5($user . time());
    }

    public function encrypt(string $data, string $key): string
    {
        return openssl_encrypt($data, self::CIPHER, $key, OPENSSL_RAW_DATA);
    }

    public function keys(): array
    {
        $weak = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        openssl_sign($data, $signature, $weak);
        return [$weak, $ec, RSA::createKey(1024), new TripleDES('cbc')];
    }

    public function password(string $p): string
    {
        return password_hash($p, PASSWORD_ARGON2ID);
    }

    public function token(array $payload, string $key): string
    {
        // JWT::encode($payload, $key, 'none') is only a comment.
        $jwt = JWT::encode($payload, $key, 'HS256');
        JWT::decode($jwt, new Key($key, 'RS256'));
        return hash_hmac('sha256', $jwt, $key) . bin2hex(random_bytes(16));
    }

    public function fetch(string $url): string
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_0]);
        $bits = 256;
        openssl_encrypt($url, "aes-$bits-cbc", 'k');
        return (string) curl_exec($ch);
    }
}
