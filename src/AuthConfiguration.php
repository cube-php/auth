<?php

namespace Cube\Packages\Auth;

use Cube\App\App;
use Cube\Packages\Auth\Exceptions\AuthSetupException;

/**
 * Centralized reader and validator for config/auth.php values.
 */
class AuthConfiguration
{
    protected ?array $config = null;

    /**
     * Return the full auth config, loading it once per service instance.
     *
     * @return array
     */
    public function all(): array
    {
        if ($this->config) {
            return $this->config;
        }

        $config = App::getConfig('auth');

        if (!$config) {
            throw new AuthSetupException('Invalid Auth Configuration');
        }

        $this->config = $config;
        return $config;
    }

    /**
     * Return an optional auth config value.
     *
     * @param string $name
     * @param mixed $default
     * @return mixed
     */
    public function get(string $name, mixed $default = null): mixed
    {
        return $this->all()[$name] ?? $default;
    }

    /**
     * Return a required auth config value.
     *
     * @param string $name
     * @return mixed
     */
    public function require(string $name): mixed
    {
        $value = $this->get($name);

        if (!$value) {
            throw new AuthSetupException(
                sprintf('Auth config "%s" not found', $name)
            );
        }

        return $value;
    }

    /**
     * Return the configured JWT signing key and algorithm.
     *
     * @return array
     */
    public function jwtConfig(): array
    {
        $jwt_config = $this->get(AuthConfig::JWT);

        if (!$jwt_config) {
            throw new AuthSetupException('Auth JWT not configured');
        }

        $key = $jwt_config['key'] ?? null;
        $alg = $jwt_config['alg'] ?? null;

        if (!$key || !$alg) {
            throw new AuthSetupException('Auth JWT key and algorithm must be configured');
        }

        return [$key, $alg];
    }
}
