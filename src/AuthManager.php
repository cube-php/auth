<?php

namespace Cube\Packages\Auth;

use Cube\Interfaces\ModelInterface;
use Cube\Misc\EventManager;

/**
 * Coordinates the auth package services behind one instance API.
 */
class AuthManager
{
    public function __construct(
        protected CredentialsAuthenticator $credentials,
        protected SessionGuard $session,
        protected JwtGuard $jwt
    ) {
    }

    /**
     * Create the package's default auth service graph.
     *
     * @return self
     */
    public static function default(): self
    {
        $config = new AuthConfiguration();
        $auth_name = 'CubeAuthSession';
        $remember = new RememberTokenService($config, $auth_name);

        return new self(
            new CredentialsAuthenticator($config),
            new SessionGuard($config, $remember, $auth_name),
            new JwtGuard($config)
        );
    }

    /**
     * Validate credentials, persist the session, and emit the authenticated event.
     *
     * @param string $field
     * @param string $secret
     * @param boolean $remember
     * @return bool
     */
    public function attempt(string $field, string $secret, bool $remember = false): bool
    {
        $user = $this->auth($field, $secret);
        $result = $this->session->login($user, $remember);
        $this->dispatchAuthenticatedEvent($user);
        return $result;
    }

    /**
     * Validate credentials without mutating session state.
     *
     * @param string $field
     * @param string $secret
     * @return mixed
     */
    public function auth(string $field, string $secret)
    {
        return $this->credentials->authenticate($field, $secret);
    }

    /**
     * Validate credentials and issue a JWT instead of a session login.
     *
     * @param string $field
     * @param string $secret
     * @param array $options
     * @return AuthJwtAttemptResult
     */
    public function loginWithJwt(string $field, string $secret, array $options = []): AuthJwtAttemptResult
    {
        $user = $this->auth($field, $secret);
        return $this->jwt->forUser($user, $options);
    }

    /**
     * Validate a JWT and resolve the matching auth user.
     *
     * @param string $token
     * @return AuthJwtResult
     */
    public function attemptJwt(string $token): AuthJwtResult
    {
        return $this->jwt->attempt($token);
    }

    /**
     * Issue a JWT for an already resolved auth user.
     *
     * @param ModelInterface $user
     * @param array $options
     * @return AuthJwtAttemptResult
     */
    public function jwtFor(ModelInterface $user, array $options = []): AuthJwtAttemptResult
    {
        return $this->jwt->forUser($user, $options);
    }

    /**
     * Login directly by primary key.
     *
     * @param mixed $value
     * @param boolean $remember
     * @return bool
     */
    public function authByKey(mixed $value, bool $remember = false): bool
    {
        return $this->session->loginByKey($value, $remember);
    }

    /**
     * Return the current session or remember-cookie user.
     *
     * @return mixed
     */
    public function user(): mixed
    {
        return $this->session->user();
    }

    /**
     * Clear session and remember-cookie auth state.
     *
     * @return bool
     */
    public function logout(): bool
    {
        return $this->session->logout();
    }

    /**
     * Notify listeners after a session login succeeds.
     *
     * @param ModelInterface $user
     * @return void
     */
    protected function dispatchAuthenticatedEvent(ModelInterface $user): void
    {
        EventManager::dispatchEvent(
            handler: AuthEvents::AUTHENTICATED,
            arg: $user
        );
    }
}
