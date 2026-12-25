<?php

declare(strict_types=1);

/*
 * Writes src/test/resources/vectors.json: credentials as the PHP client sends them to Keycloak, made by real PHP and
 * Symfony hashers, with the password and the expected verification result (TDD-003 §4.5).
 *
 * Run in the stand's PHP image from the repository root:
 *   docker run --rm -v "$PWD:/w" -w /w/tools/vectors keycloak-cluster-symfony \
 *     sh -c 'composer install --no-progress && php generate.php'
 *
 * Hashes use random salts, so every run gives a different file; the committed file is the reference.
 */

use Composer\InstalledVersions;
use Symfony\Component\PasswordHasher\Hasher\MessageDigestPasswordHasher;
use Symfony\Component\PasswordHasher\Hasher\NativePasswordHasher;
use Symfony\Component\PasswordHasher\Hasher\Pbkdf2PasswordHasher;
use Symfony\Component\PasswordHasher\Hasher\SodiumPasswordHasher;

require __DIR__ . '/vendor/autoload.php';

const PASSWORD = 'correct horse battery staple';
const WRONG = 'correct horse battery stapler';
const UNICODE = "пароль-ü-\u{1F511}-密码";
const SALT = 'p3pp3r-S4lt';

$vectors = [];

/**
 * @param array<string, string|int> $parameters
 */
function credential(
    string $id,
    string $value,
    int $iterations,
    array $parameters = [],
    ?string $salt = null,
    bool $emptySaltKey = false,
): array {
    $credentialData = ['algorithm' => $id, 'hashIterations' => $iterations];
    if ($parameters !== []) {
        $credentialData['additionalParameters'] = array_map(
            static fn (string|int $v): array => [(string) $v],
            $parameters,
        );
    }

    $secretData = ['value' => $value];
    if ($salt !== null) {
        $secretData['salt'] = base64_encode($salt);
    } elseif ($emptySaltKey) {
        // The shape client 0.1–0.3 sent: an empty salt.
        $secretData['salt'] = '';
    }

    return ['credentialData' => $credentialData, 'secretData' => $secretData];
}

function add(string $name, array $credential, string $password, bool $expected, string $source): void
{
    global $vectors;
    $vectors[] = [
        'name' => $name,
        'id' => $credential['credentialData']['algorithm'],
        'source' => $source,
        'credentialData' => $credential['credentialData'],
        'secretData' => $credential['secretData'],
        'password' => $password,
        'expected' => $expected,
    ];
}

/** A positive vector plus the same credential with a wrong password. */
function pair(string $name, array $credential, string $password, string $source): void
{
    add($name, $credential, $password, true, $source);
    add($name . ' / wrong password', $credential, $password === WRONG ? PASSWORD : WRONG, false, $source);
}

/** The same credential under another algorithm id (alias), positive only. */
function alias(string $name, array $credential, string $aliasId, string $password, string $source): void
{
    $credential['credentialData']['algorithm'] = $aliasId;
    pair($name . ' / alias ' . $aliasId, $credential, $password, $source);
}

/** @param callable(array): array $mutate */
function negative(string $name, array $credential, callable $mutate, string $password, string $source): void
{
    add($name, $mutate($credential), $password, false, $source);
}

function withValue(string $value): callable
{
    return static function (array $c) use ($value): array {
        $c['secretData']['value'] = $value;

        return $c;
    };
}

function withParameter(string $key, string $value): callable
{
    return static function (array $c) use ($key, $value): array {
        $c['credentialData']['additionalParameters'][$key] = [$value];

        return $c;
    };
}

// ---------------------------------------------------------------------------------------------- php-argon2
$low = ['memory_cost' => 1024, 'time_cost' => 1, 'threads' => 1];

$h = password_hash(PASSWORD, PASSWORD_ARGON2ID, $low);
$argonId = credential('php-argon2', $h, 1);
pair('php-argon2 argon2id low cost', $argonId, PASSWORD, 'password_hash');
foreach (['argon', 'argon2i', 'argon2id'] as $a) {
    alias('php-argon2 argon2id low cost', $argonId, $a, PASSWORD, 'password_hash');
}
pair('php-argon2 argon2i low cost', credential('php-argon2', password_hash(PASSWORD, PASSWORD_ARGON2I, $low), 1), PASSWORD, 'password_hash');
pair('php-argon2 unicode password', credential('php-argon2', password_hash(UNICODE, PASSWORD_ARGON2ID, $low), 1), UNICODE, 'password_hash');
add(
    'php-argon2 PHP defaults (m=65536,t=4,p=1)',
    credential('php-argon2', password_hash(PASSWORD, PASSWORD_ARGON2ID), PASSWORD_ARGON2_DEFAULT_TIME_COST),
    PASSWORD,
    true,
    'password_hash',
);
pair('php-argon2 threads=2', credential('php-argon2', password_hash(PASSWORD, PASSWORD_ARGON2ID, ['memory_cost' => 1024, 'time_cost' => 2, 'threads' => 2]), 2), PASSWORD, 'password_hash');
pair('php-argon2 Symfony sodium hasher', credential('php-argon2', (new SodiumPasswordHasher(3, 16 * 1024 * 1024))->hash(PASSWORD), 3), PASSWORD, 'SodiumPasswordHasher');
pair('php-argon2 Symfony native argon2id hasher', credential('php-argon2', (new NativePasswordHasher(3, 1024 * 1024, null, PASSWORD_ARGON2ID))->hash(PASSWORD), 3), PASSWORD, 'NativePasswordHasher');
add('php-argon2 client 0.1-0.3 shape (alias argon, empty salt)', credential('argon', $h, 1, [], null, true), PASSWORD, true, 'password_hash');

negative('php-argon2 truncated hash', $argonId, withValue(substr($h, 0, -5)), PASSWORD, 'mutation');
negative('php-argon2 argon2d is rejected', $argonId, withValue(str_replace('$argon2id$', '$argon2d$', $h)), PASSWORD, 'mutation');
negative('php-argon2 not a PHC string', $argonId, withValue('argon2id' . $h), PASSWORD, 'mutation');
negative('php-argon2 invalid base64 hash', $argonId, withValue(substr($h, 0, -4) . '!!!!'), PASSWORD, 'mutation');
negative('php-argon2 unknown parameter', $argonId, withParameter('pepper', 'x'), PASSWORD, 'mutation');
negative('php-argon2 memory over limit (262145 KiB)', $argonId, withValue(str_replace('m=1024', 'm=262145', $h)), PASSWORD, 'limit');
negative('php-argon2 time over limit (11)', $argonId, withValue(str_replace(',t=1,', ',t=11,', $h)), PASSWORD, 'limit');
negative('php-argon2 parallelism over limit (5)', $argonId, withValue(str_replace(',p=1$', ',p=5$', $h)), PASSWORD, 'limit');
negative('php-argon2 non-numeric memory', $argonId, withValue(str_replace('m=1024', 'm=1k', $h)), PASSWORD, 'mutation');
add('php-argon2 empty password', $argonId, '', false, 'mutation');

// ---------------------------------------------------------------------------------------------- php-bcrypt
$b = password_hash(PASSWORD, PASSWORD_BCRYPT, ['cost' => 4]);
$bcrypt = credential('php-bcrypt', $b, 4);
pair('php-bcrypt $2y$ cost 4', $bcrypt, PASSWORD, 'password_hash');
alias('php-bcrypt $2y$ cost 4', $bcrypt, 'bcrypt', PASSWORD, 'password_hash');
// For ASCII passwords $2a$, $2b$ and $2y$ give the same output; PHP writes only $2y$.
pair('php-bcrypt $2a$ (prefix rewritten)', credential('php-bcrypt', '$2a$' . substr($b, 4), 4), PASSWORD, 'password_hash, prefix rewritten');
pair('php-bcrypt $2b$ (prefix rewritten)', credential('php-bcrypt', '$2b$' . substr($b, 4), 4), PASSWORD, 'password_hash, prefix rewritten');
add('php-bcrypt PHP default cost', credential('php-bcrypt', password_hash(PASSWORD, PASSWORD_BCRYPT), 12), PASSWORD, true, 'password_hash');
pair('php-bcrypt unicode password', credential('php-bcrypt', password_hash(UNICODE, PASSWORD_BCRYPT, ['cost' => 4]), 4), UNICODE, 'password_hash');

$p72 = str_repeat('a', 71) . 'b';
pair('php-bcrypt exactly 72 bytes', credential('php-bcrypt', password_hash($p72, PASSWORD_BCRYPT, ['cost' => 4]), 4), $p72, 'password_hash');
$long = str_repeat('x', 72) . '-tail-ignored-by-php';
$longHash = credential('php-bcrypt', password_hash($long, PASSWORD_BCRYPT, ['cost' => 4]), 4);
add('php-bcrypt over 72 bytes, plain PHP truncates', $longHash, $long, true, 'password_hash');
add('php-bcrypt over 72 bytes, plain PHP: the first 72 bytes match too', $longHash, str_repeat('x', 72), true, 'password_hash');

$sfLong = credential('php-bcrypt', (new NativePasswordHasher(null, null, 4, PASSWORD_BCRYPT))->hash($long), 4, ['prehash' => 'symfony-sha512']);
add('php-bcrypt over 72 bytes, Symfony pre-hash', $sfLong, $long, true, 'NativePasswordHasher');
add('php-bcrypt over 72 bytes, Symfony pre-hash: the first 72 bytes do not match', $sfLong, str_repeat('x', 72), false, 'NativePasswordHasher');
$noPrehash = $sfLong;
unset($noPrehash['credentialData']['additionalParameters']);
add('php-bcrypt Symfony pre-hashed hash without the prehash parameter', $noPrehash, $long, false, 'NativePasswordHasher');
$nul = "nul\0byte";
pair('php-bcrypt NUL byte, Symfony pre-hash', credential('php-bcrypt', (new NativePasswordHasher(null, null, 4, PASSWORD_BCRYPT))->hash($nul), 4, ['prehash' => 'symfony-sha512']), $nul, 'NativePasswordHasher');
pair('php-bcrypt short password with the prehash parameter (not pre-hashed)', credential('php-bcrypt', (new NativePasswordHasher(null, null, 4, PASSWORD_BCRYPT))->hash(PASSWORD), 4, ['prehash' => 'symfony-sha512']), PASSWORD, 'NativePasswordHasher');
add('php-bcrypt client 0.1-0.3 shape (alias bcrypt, empty salt)', credential('bcrypt', $b, 4, [], null, true), PASSWORD, true, 'password_hash');

negative('php-bcrypt truncated hash', $bcrypt, withValue(substr($b, 0, -1)), PASSWORD, 'mutation');
negative('php-bcrypt $2x$ is rejected', $bcrypt, withValue('$2x$' . substr($b, 4)), PASSWORD, 'mutation');
negative('php-bcrypt cost over limit (16)', $bcrypt, withValue('$2y$16$' . substr($b, 7)), PASSWORD, 'limit');
negative('php-bcrypt cost under 4 (03)', $bcrypt, withValue('$2y$03$' . substr($b, 7)), PASSWORD, 'mutation');
negative('php-bcrypt unknown prehash value', $bcrypt, withParameter('prehash', 'typo3'), PASSWORD, 'mutation');
negative('php-bcrypt unknown parameter', $bcrypt, withParameter('cost', '4'), PASSWORD, 'mutation');

// -------------------------------------------------------------------------------------- symfony-message-digest
/** @return array{0: array, 1: string} */
function digest(string $algorithm, bool $base64, int $iterations, ?string $salt, string $password, bool $omitDefaults = false): array
{
    $hash = (new MessageDigestPasswordHasher($algorithm, $base64, $iterations))->hash($password, $salt);
    $params = $omitDefaults ? [] : [
        'hashAlgorithm' => $algorithm,
        'encoding' => $base64 ? 'base64' : 'hex',
        'iterations' => $iterations,
    ];

    return [credential('symfony-message-digest', $hash, $iterations, $params, $salt), $hash];
}

[$md, $mdHash] = digest('sha512', true, 5000, SALT, PASSWORD);
pair('symfony-message-digest sha512 base64 5000 salted (Symfony defaults)', $md, PASSWORD, 'MessageDigestPasswordHasher');
pair('symfony-message-digest defaults omitted', digest('sha512', true, 5000, SALT, PASSWORD, true)[0], PASSWORD, 'MessageDigestPasswordHasher');
pair('symfony-message-digest sha512 hex 1 unsalted', digest('sha512', false, 1, null, PASSWORD)[0], PASSWORD, 'MessageDigestPasswordHasher');
pair('symfony-message-digest md5 base64 1 salted', digest('md5', true, 1, SALT, PASSWORD)[0], PASSWORD, 'MessageDigestPasswordHasher');
pair('symfony-message-digest sha1 hex 10 salted', digest('sha1', false, 10, SALT, PASSWORD)[0], PASSWORD, 'MessageDigestPasswordHasher');
pair('symfony-message-digest sha256 base64 5000 unicode salt and password', digest('sha256', true, 5000, 'соль-ü', UNICODE)[0], UNICODE, 'MessageDigestPasswordHasher');
pair('symfony-message-digest sha384 base64 2 salted', digest('sha384', true, 2, SALT, PASSWORD)[0], PASSWORD, 'MessageDigestPasswordHasher');

// What the hash would be for a salt with braces if nobody checked; Symfony refuses such salts, so must we.
$braceSalt = 'a{b';
$salted = PASSWORD . '{' . $braceSalt . '}';
add(
    'symfony-message-digest salt with a brace is rejected',
    credential('symfony-message-digest', base64_encode(hash('sha512', $salted, true)), 1, ['hashAlgorithm' => 'sha512', 'encoding' => 'base64', 'iterations' => 1], $braceSalt),
    PASSWORD,
    false,
    'computed without Symfony\'s salt check',
);
negative('symfony-message-digest wrong salt', $md, static function (array $c): array {
    $c['secretData']['salt'] = base64_encode('other-salt');

    return $c;
}, PASSWORD, 'mutation');
negative('symfony-message-digest unsupported algorithm', $md, withParameter('hashAlgorithm', 'whirlpool'), PASSWORD, 'mutation');
negative('symfony-message-digest non-numeric iterations', $md, withParameter('iterations', 'abc'), PASSWORD, 'mutation');
negative('symfony-message-digest zero iterations', $md, withParameter('iterations', '0'), PASSWORD, 'mutation');
negative('symfony-message-digest iterations over limit (1000001)', $md, withParameter('iterations', '1000001'), PASSWORD, 'limit');
negative('symfony-message-digest unknown encoding', $md, withParameter('encoding', 'base32'), PASSWORD, 'mutation');
negative('symfony-message-digest invalid base64 value', $md, withValue('***' . substr($mdHash, 3)), PASSWORD, 'mutation');
negative('symfony-message-digest unknown parameter', $md, withParameter('algorithm', 'sha512'), PASSWORD, 'mutation');

// ------------------------------------------------------------------------------------------------ symfony-pbkdf2
/** @return array{0: array, 1: string} */
function pbkdf2(string $algorithm, bool $base64, int $iterations, int $length, ?string $salt, string $password, bool $omitDefaults = false): array
{
    $hash = (new Pbkdf2PasswordHasher($algorithm, $base64, $iterations, $length))->hash($password, $salt);
    $params = $omitDefaults ? [] : [
        'hashAlgorithm' => $algorithm,
        'encoding' => $base64 ? 'base64' : 'hex',
        'iterations' => $iterations,
        'keyLength' => $length,
    ];

    return [credential('symfony-pbkdf2', $hash, $iterations, $params, $salt), $hash];
}

[$pb, $pbHash] = pbkdf2('sha512', true, 1000, 40, SALT, PASSWORD);
pair('symfony-pbkdf2 sha512 base64 1000 40 salted (Symfony defaults)', $pb, PASSWORD, 'Pbkdf2PasswordHasher');
pair('symfony-pbkdf2 defaults omitted', pbkdf2('sha512', true, 1000, 40, SALT, PASSWORD, true)[0], PASSWORD, 'Pbkdf2PasswordHasher');
pair('symfony-pbkdf2 sha256 hex 1000 20 salted', pbkdf2('sha256', false, 1000, 20, SALT, PASSWORD)[0], PASSWORD, 'Pbkdf2PasswordHasher');
pair('symfony-pbkdf2 sha512 base64 1000 64 empty salt', pbkdf2('sha512', true, 1000, 64, null, PASSWORD)[0], PASSWORD, 'Pbkdf2PasswordHasher');
pair('symfony-pbkdf2 sha1 base64 100 40 salted', pbkdf2('sha1', true, 100, 40, SALT, PASSWORD)[0], PASSWORD, 'Pbkdf2PasswordHasher');
pair('symfony-pbkdf2 sha384 base64 10 unicode', pbkdf2('sha384', true, 10, 48, 'соль-ü', UNICODE)[0], UNICODE, 'Pbkdf2PasswordHasher');

negative('symfony-pbkdf2 wrong key length', $pb, withParameter('keyLength', '41'), PASSWORD, 'mutation');
negative('symfony-pbkdf2 key length 0', $pb, withParameter('keyLength', '0'), PASSWORD, 'mutation');
negative('symfony-pbkdf2 key length over 512', $pb, withParameter('keyLength', '513'), PASSWORD, 'mutation');
negative('symfony-pbkdf2 unsupported algorithm (md5)', $pb, withParameter('hashAlgorithm', 'md5'), PASSWORD, 'mutation');
negative('symfony-pbkdf2 iterations over limit (1000001)', $pb, withParameter('iterations', '1000001'), PASSWORD, 'limit');
negative('symfony-pbkdf2 truncated value', $pb, withValue(substr($pbHash, 0, -4)), PASSWORD, 'mutation');

// ------------------------------------------------------------------------------------------------------------ md5
$m = md5(PASSWORD);
$md5 = credential('md5', $m, 1);
pair('md5 lower case', $md5, PASSWORD, 'md5()');
pair('md5 upper case', credential('md5', strtoupper($m), 1), PASSWORD, 'md5()');
pair('md5 unicode password', credential('md5', md5(UNICODE), 1), UNICODE, 'md5()');
add('md5 client 0.1-0.3 shape (empty salt)', credential('md5', $m, 1, [], null, true), PASSWORD, true, 'md5()');
negative('md5 31 characters', $md5, withValue(substr($m, 0, 31)), PASSWORD, 'mutation');
negative('md5 non-hex characters', $md5, withValue('z' . substr($m, 1)), PASSWORD, 'mutation');
negative('md5 unknown parameter', $md5, withParameter('salted', 'true'), PASSWORD, 'mutation');

// ---------------------------------------------------------------------------------------------------------- write
$out = [
    'generator' => [
        'script' => 'tools/vectors/generate.php',
        'php' => PHP_VERSION,
        'symfony/password-hasher' => InstalledVersions::getPrettyVersion('symfony/password-hasher'),
        'limits' => 'defaults of ADR 0011: argon2 m<=262144 KiB, t<=10, p<=4; bcrypt cost 4..15; iterations<=1000000',
    ],
    'vectors' => $vectors,
];

$target = dirname(__DIR__, 2) . '/src/test/resources/vectors.json';
if (!is_dir(dirname($target))) {
    mkdir(dirname($target), 0o755, true);
}
file_put_contents(
    $target,
    json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . "\n",
);

// Self-check: every positive vector verifies with the PHP side, so a vector cannot be wrong at birth.
foreach ($vectors as $v) {
    $value = $v['secretData']['value'];
    $ok = match (true) {
        !$v['expected'] => true,
        str_starts_with($value, '$') => str_contains($v['source'], 'Hasher') && !str_contains($v['source'], 'Sodium')
            ? (new NativePasswordHasher())->verify($value, $v['password'])
            : password_verify($v['password'], $value),
        default => true,
    };
    if (!$ok) {
        fwrite(STDERR, "self-check failed: {$v['name']}\n");
        exit(1);
    }
}

printf("%d vectors (%d positive) written to %s\n", count($vectors), count(array_filter($vectors, static fn ($v) => $v['expected'])), $target);
