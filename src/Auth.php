<?php

namespace Cube\Packages\Auth;

use Cube\Http\Request;
use Cube\Interfaces\ModelInterface;

/**
 * Backward-compatible static facade for the auth package.
 */
class Auth
{
    private static ?AuthManager $manager = null;

    /**
     * Attempt to log user in.
     *
     * @param string $field
     * @param string $secret
     * @param boolean $remember
     * @return boolean
     */
    public static function attempt(string $field, string $secret, bool $remember = false): bool
    {
        return self::manager()->attempt($field, $secret, $remember);
    }

    /**
     * Auth user by jwt.
     *
     * @param string $token
     * @return AuthJwtResult
     */
    public static function attemptJwt(string $token): AuthJwtResult
    {
        return self::manager()->attemptJwt($token);
    }

    /**
     * Attempt authorization and return jwt token.
     *
     * @param string $field Model field name
     * @param string $secret Password
     * @param array $options Other options to add to jwt
     * @return AuthJwtAttemptResult
     */
    public static function attempt2json(string $field, string $secret, array $options = []): AuthJwtAttemptResult
    {
        return self::loginWithJwt($field, $secret, $options);
    }

    /**
     * Attempt authorization and return jwt token.
     *
     * @param string $field Model field name
     * @param string $secret Password
     * @param array $options Other options to add to jwt
     * @return AuthJwtAttemptResult
     */
    public static function loginWithJwt(string $field, string $secret, array $options = []): AuthJwtAttemptResult
    {
        return self::manager()->loginWithJwt($field, $secret, $options);
    }

    /**
     * Auth user by key.
     *
     * @param mixed $value
     * @param boolean $remember
     * @return boolean
     */
    public static function authByKey($value, bool $remember = false): bool
    {
        return self::manager()->authByKey($value, $remember);
    }

    /**
     * Retrieve token from request header.
     *
     * @param AuthTokenType $type
     * @param Request|null $request
     * @return string
     */
    public static function getTokenFromRequest(AuthTokenType $type, ?Request $request = null): string
    {
        return RequestTokenExtractor::getTokenFromRequest($type, $request);
    }

    /**
     * User.
     *
     * @return mixed
     */
    public static function user(): mixed
    {
        return self::manager()->user();
    }

    /**
     * Log user out.
     *
     * @return bool
     */
    public static function logout(): bool
    {
        return self::manager()->logout();
    }

    /**
     * Perform authentication.
     *
     * @param string $field
     * @param string $secret
     * @return mixed
     */
    public static function auth(string $field, string $secret)
    {
        return self::manager()->auth($field, $secret);
    }

    /**
     * Generate jwt for $user.
     *
     * @param ModelInterface $user
     * @param array $options
     * @return AuthJwtAttemptResult
     */
    public static function jwtFor(ModelInterface $user, array $options = array()): AuthJwtAttemptResult
    {
        return self::manager()->jwtFor($user, $options);
    }

    /**
     * Lazily build the default manager used by the facade methods.
     *
     * @return AuthManager
     */
    protected static function manager(): AuthManager
    {
        if (self::$manager) {
            return self::$manager;
        }

        self::$manager = AuthManager::default();
        return self::$manager;
    }
}
