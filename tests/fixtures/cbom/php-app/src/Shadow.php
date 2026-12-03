<?php
namespace App\Util;

function md5(string $s): string
{
    return \hash('sha3-256', $s);
}

echo md5('not the global md5');
echo \sha1('the global sha1');
