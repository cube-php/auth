<?php

namespace Cube\Packages\Auth;

use Cube\Http\Cookie;
use Cube\Http\Request;
use Cube\Http\Session;
use Cube\Interfaces\ModelInterface;

/**
 * Creates and verifies signed remember-me cookies.
 */
class RememberTokenService
{
    public function __construct(
        protected AuthConfiguration $config,
        protected string $auth_name
    ) {
    }

    /**
     * Queue a remember-me cookie for the provided user primary key.
     *
     * @param mixed $primary_key
     * @return void
     */
    public function remember(mixed $primary_key): void
    {
        $value = $this->generate($primary_key);

        if (!$value) {
            return;
        }

        $expiry = $this->config->require(AuthConfig::COOKIE_EXPIRY);

        Cookie::set(
            expires: time() + getdays($expiry),
            name: $this->auth_name,
            value: $value,
            domain: $this->config->get(AuthConfig::COOKIE_DOMAIN, ''),
            secure: $this->isSecure(),
            httponly: true,
            samesite: $this->config->get(AuthConfig::COOKIE_SAMESITE, 'Lax'),
        );
    }

    /**
     * Validate the remember cookie and restore its user into the session.
     *
     * @return ModelInterface|null
     */
    public function userFromCookie(): ?ModelInterface
    {
        $request = app(Request::class);
        $key = $this->config->get(AuthConfig::COOKIE_HASH_KEY);

        if (!$key) {
            return null;
        }

        $auth_cookie = Cookie::get($this->auth_name);
        $auth_vars = explode(':', $auth_cookie ?? '');
        $auth_payload = $auth_vars[0] ?? null;
        $auth_hash_value = $auth_vars[1] ?? null;

        if (!$auth_cookie || !$auth_payload || !$auth_hash_value) {
            return null;
        }

        $payload = $this->decodePayload($auth_payload);

        if (!$payload || time() > ($payload['exp'] ?? 0)) {
            Cookie::remove($this->auth_name);
            return null;
        }

        $value = $payload['id'] ?? null;

        if (!$value) {
            Cookie::remove($this->auth_name);
            return null;
        }

        $hashed_value = hash_hmac('sha256', $auth_payload, $key);

        if (!hash_equals($hashed_value, $auth_hash_value)) {
            Cookie::remove($this->auth_name);
            return null;
        }

        $model = $this->config->require(AuthConfig::MODEL);
        $user = $model::find($value);

        if (!$user) {
            Cookie::remove($this->auth_name);
            return null;
        }

        $primary_key_name = $model::getPrimaryKey();
        $primary_key = $user->{$primary_key_name};

        Session::regenerate();
        $request->session()->put($this->auth_name, $primary_key);
        return $user;
    }

    /**
     * Queue removal of the remember-me cookie.
     *
     * @return void
     */
    public function forget(): void
    {
        Cookie::remove($this->auth_name);
    }

    /**
     * Build a signed payload. The HMAC covers the whole payload, including expiry.
     *
     * @param mixed $primary_key
     * @return string|null
     */
    protected function generate(mixed $primary_key): ?string
    {
        $key = $this->config->get(AuthConfig::COOKIE_HASH_KEY);

        if (!$key) {
            return null;
        }

        $expiry = $this->config->require(AuthConfig::COOKIE_EXPIRY);
        $payload = $this->encodePayload([
            'id' => (string) $primary_key,
            'exp' => time() + getdays($expiry),
            'nonce' => bin2hex(random_bytes(16)),
        ]);
        $hash_value = hash_hmac('sha256', $payload, $key);
        return concat($payload, ':', $hash_value);
    }

    /**
     * Encode JSON into a URL-safe base64 string.
     *
     * @param array $payload
     * @return string
     */
    protected function encodePayload(array $payload): string
    {
        return rtrim(strtr(base64_encode(json_encode($payload)), '+/', '-_'), '=');
    }

    /**
     * Decode a URL-safe base64 JSON payload.
     *
     * @param string $payload
     * @return array|null
     */
    protected function decodePayload(string $payload): ?array
    {
        $decoded = base64_decode(strtr($payload, '-_', '+/'), true);

        if (!$decoded) {
            return null;
        }

        $data = json_decode($decoded, true);
        return is_array($data) ? $data : null;
    }

    /**
     * Return whether auth cookies should be marked Secure.
     *
     * @return bool
     */
    protected function isSecure(): bool
    {
        return (bool) $this->config->get(AuthConfig::COOKIE_SECURE, false);
    }
}
