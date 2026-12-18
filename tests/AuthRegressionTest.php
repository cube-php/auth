<?php

require_once __DIR__ . '/Pest.php';

use Cube\Packages\Auth\AuthConfiguration;
use Cube\Packages\Auth\AuthConfig;
use Cube\Packages\Auth\AuthTokenType;
use Cube\Packages\Auth\Exceptions\AuthException;
use Cube\Packages\Auth\Exceptions\AuthJwtException;
use Cube\Packages\Auth\JwtGuard;
use Cube\Packages\Auth\RememberTokenService;
use Cube\Packages\Auth\RequestTokenExtractor;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;

beforeEach(function () {
    AuthTestUser::$users = ['42' => new AuthTestUser(42, 'user@example.test', 'secret')];
    bindAuthConfig(authTestConfig());
});

it('prevents caller options from replacing reserved JWT identity and timing claims', function () {
    $user = AuthTestUser::find(42);
    $result = (new JwtGuard(new AuthConfiguration()))->forUser($user, [
        'id' => 99,
        'sub' => '99',
        'iat' => 1,
        'nbf' => 1,
        'exp' => 2,
        'iss' => 'attacker.example.test',
        'aud' => 'other-api',
        'jti' => 'fixed',
        'role' => 'admin',
    ]);

    $payload = JWT::decode($result->token, new Key(str_repeat('test-secret-', 3), 'HS256'));

    expect($payload->id)->toBe(42)
        ->and($payload->sub)->toBe('42')
        ->and($payload->iat)->toBeGreaterThan(1)
        ->and($payload->nbf)->toBeGreaterThan(1)
        ->and($payload->exp)->toBeGreaterThan(time())
        ->and($payload->iss)->toBe('https://issuer.example.test')
        ->and($payload->aud)->toBe('auth-api')
        ->and($payload->jti)->not->toBe('fixed')
        ->and($payload->role)->toBe('admin');
});

it('rejects a validly signed JWT with a mismatched issuer or audience', function () {
    $guard = new JwtGuard(new AuthConfiguration());
    $wrongIssuer = JWT::encode([
        'sub' => '42', 'iat' => time(), 'nbf' => time(), 'exp' => time() + 60,
        'iss' => 'https://other.example.test', 'aud' => 'auth-api',
    ], str_repeat('test-secret-', 3), 'HS256');

    expect(fn() => $guard->attempt($wrongIssuer))
        ->toThrow(AuthJwtException::class, 'Invalid JWT issuer');

    $wrongAudience = JWT::encode([
        'sub' => '42', 'iat' => time(), 'nbf' => time(), 'exp' => time() + 60,
        'iss' => 'https://issuer.example.test', 'aud' => 'other-api',
    ], str_repeat('test-secret-', 3), 'HS256');

    expect(fn() => $guard->attempt($wrongAudience))
        ->toThrow(AuthJwtException::class, 'Invalid JWT audience');
});

it('extracts a case-insensitive typed token and rejects malformed authorization headers', function () {
    expect(RequestTokenExtractor::getTokenFromRequest(
        AuthTokenType::BEARER,
        makeAuthRequest('bEaReR abc.def.ghi')
    ))->toBe('abc.def.ghi');

    expect(fn() => RequestTokenExtractor::getTokenFromRequest(
        AuthTokenType::BEARER,
        makeAuthRequest('Bearer')
    ))->toThrow(AuthException::class);

    expect(fn() => RequestTokenExtractor::getTokenFromRequest(
        AuthTokenType::BEARER,
        makeAuthRequest('BearerXYZ token')
    ))->toThrow(AuthException::class);
});

it('authenticates through the matching login field and rejects an incorrect password', function () {
    $authenticator = new \Cube\Packages\Auth\CredentialsAuthenticator(new AuthConfiguration());

    expect($authenticator->authenticate('user@example.test', 'secret')->id)->toBe(42)
        ->and(fn() => $authenticator->authenticate('user@example.test', 'wrong'))
        ->toThrow(\Cube\Packages\Auth\Exceptions\AuthException::class, 'Invalid credentials');
});

it('rotates the session id when restoring a user from a remember cookie', function () {
    app()->resetScoped();

    $cookieKey = str_repeat('remember-key-', 3);
    $encodedPayload = rtrim(strtr(base64_encode(json_encode([
        'id' => '42',
        'exp' => time() + 3600,
        'nonce' => bin2hex(random_bytes(16)),
    ])), '+/', '-_'), '=');
    $cookieValue = $encodedPayload . ':' . hash_hmac('sha256', $encodedPayload, $cookieKey);
    $request = new \Cube\Http\Request(
        new \Cube\Misc\Collection(['request_method' => 'GET']),
        new \Cube\Misc\Collection(),
        new \Cube\Misc\Collection(['CubeAuthSession' => $cookieValue]),
        new \Cube\Misc\Collection(),
        new \Cube\Misc\Collection(),
        new \Cube\Misc\Collection(),
    );
    bindAuthRequest($request);
    $oldSessionId = $request->session()->id();

    $user = (new RememberTokenService(new AuthConfiguration(), 'CubeAuthSession'))->userFromCookie();

    expect($user->id)->toBe(42)
        ->and($request->session()->id())->not->toBe($oldSessionId)
        ->and($request->session()->get('CubeAuthSession'))->toBe(42);
});
