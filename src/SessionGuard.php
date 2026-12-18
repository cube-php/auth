<?php

namespace Cube\Packages\Auth;

use Cube\Http\Session;
use Cube\Interfaces\ModelInterface;

/**
 * Owns session-backed authentication state.
 */
class SessionGuard
{
    public function __construct(
        protected AuthConfiguration $config,
        protected RememberTokenService $remember,
        protected string $auth_name
    ) {}

    /**
     * Store the configured model primary key in the auth session.
     *
     * @param ModelInterface $user
     * @param boolean $remember
     * @return bool
     */
    public function login(ModelInterface $user, bool $remember = false): bool
    {
        $model = $this->config->require(AuthConfig::MODEL);
        $primary_key_name = $model::getPrimaryKey();
        $primary_key = $user->{$primary_key_name};

        return $this->loginByKey($primary_key, $remember);
    }

    /**
     * Store an auth primary key directly in the session.
     *
     * @param mixed $value
     * @param boolean $remember
     * @return bool
     */
    public function loginByKey(mixed $value, bool $remember = false): bool
    {
        Session::regenerate();
        Session::set($this->auth_name, $value);

        if ($remember) {
            $this->remember->remember($value);
        }

        return true;
    }

    /**
     * Resolve the current user from session first, then remember cookie.
     *
     * @return mixed
     */
    public function user(): mixed
    {
        $auth_id = Session::get($this->auth_name);

        if (!$auth_id) {
            return $this->remember->userFromCookie();
        }

        $model = $this->config->require(AuthConfig::MODEL);
        $user = $model::find($auth_id);

        if (!$user) {
            return null;
        }

        return $user;
    }

    /**
     * Remove all session-backed auth state.
     *
     * @return bool
     */
    public function logout(): bool
    {
        Session::remove($this->auth_name);
        $this->remember->forget();
        return true;
    }
}
