<?php

namespace Cube\Packages\Auth;

use Cube\Packages\Auth\Exceptions\AuthException;
use Cube\Packages\Auth\Exceptions\AuthSetupException;

/**
 * Validates login credentials against the configured auth model.
 */
class CredentialsAuthenticator
{
    public function __construct(protected AuthConfiguration $config)
    {
    }

    /**
     * Resolve a user by an allowed login field and verify its secret.
     *
     * @param string $field
     * @param string $secret
     * @return mixed
     */
    public function authenticate(string $field, string $secret)
    {
        $combinations = $this->config->require(AuthConfig::COMBINATION);
        $hash_method = $this->config->require(AuthConfig::HASH_METHOD);
        $error_msg = $this->config->require(AuthConfig::ERROR_MESSAGE);
        $model = $this->config->require(AuthConfig::MODEL);

        $auth_fields = $combinations['fields'] ?? null;

        if (!$auth_fields) {
            throw new AuthSetupException('"fields" not declared on "config.auth.combinations"');
        }

        $auth_field_names = array_keys($auth_fields);
        $auth_field_name = null;

        if (!$field) {
            throw new AuthException(
                concat('Enter ', implode(' or', $auth_field_names), ' to login')
            );
        }

        foreach ($auth_fields as $field_name => $fn) {
            if ($fn && $fn($field)) {
                $auth_field_name = $field_name;
                break;
            }

            if (!$fn) {
                $auth_field_name = $field_name;
                continue;
            }
        }

        $secret_key_name = $combinations['secret_key'] ?? null;

        if (!$secret_key_name) {
            throw new AuthSetupException('"secret_key" not specified on "config.auth.combinations"');
        }

        $user = $model::findBy($auth_field_name, $field);

        if (!$user) {
            throw new AuthException($error_msg);
        }

        $server_secret = $user->{$secret_key_name};

        if (!$hash_method($secret, $server_secret)) {
            throw new AuthException($error_msg);
        }

        return $user;
    }
}
