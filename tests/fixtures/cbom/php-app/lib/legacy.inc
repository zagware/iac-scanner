<?php
$cipher = "des-ede3-cbc";
$ctx = stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_SSLv3_CLIENT]]);
$out = openssl_encrypt($data, $cipher, $key);
$enc = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_ECB, $iv);
$hash = crypt($password, '$1$' . $salt);
