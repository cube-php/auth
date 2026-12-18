<?php

namespace Cube\Packages\Auth;

use Cube\Interfaces\ModelInterface;
use Cube\Packages\Auth\Exceptions\AuthException;
use Cube\Packages\Auth\Exceptions\AuthJwtException;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use InvalidArgumentException;
use Throwable;

/**
 * Issues and validates JWTs for the configured auth model.
 */
class JwtGuard
{
    private const RESERVED_CLAIMS = ['id', 'sub', 'iat', 'nbf', 'exp', 'iss', 'aud', 'jti'];

    public function __construct(protected AuthConfiguration $config)
    {
    }

    /**
     * Decode a JWT, validate package claims, and resolve the auth user.
     *
     * @param string $token
     * @return AuthJwtResult
     */
    public function attempt(string $token): AuthJwtResult
    {
        [$key_str, $alg] = $this->config->jwtConfig();

        try {
            $payload = JWT::decode(
                $token,
                new Key($key_str, $alg)
            );
        } catch (Throwable $e) {
            throw new AuthJwtException($e->getMessage());
        }

        $this->validateClaims($payload);

        $model = $this->config->require(AuthConfig::MODEL);
        $user_id = $payload->sub ?? $payload->id ?? null;

        if (!$user_id) {
            throw new AuthJwtException('JWT subject not found');
        }

        $user = $model::find($user_id);

        if (!$user) {
            throw new AuthException(
                $this->config->require(AuthConfig::ERROR_MESSAGE)
            );
        }

        $content = (array) $payload;

        foreach (self::RESERVED_CLAIMS as $claim) {
            if (isset($content[$claim])) {
                unset($content[$claim]);
            }
        }

        return new AuthJwtResult(
            $user,
            $content
        );
    }

    /**
     * Issue a signed JWT for a configured auth model instance.
     *
     * @param ModelInterface $user
     * @param array $options
     * @return AuthJwtAttemptResult
     */
    public function forUser(ModelInterface $user, array $options = []): AuthJwtAttemptResult
    {
        $model = $this->config->require(AuthConfig::MODEL);

        if ($user::class !== $model) {
            throw new InvalidArgumentException(
                sprintf('$user is not an instance of "%s"', $model)
            );
        }

        [$key, $alg] = $this->config->jwtConfig();
        $primary_key_name = $model::getPrimaryKey();
        $primary_key = $user->{$primary_key_name};
        $payload = $this->buildPayload($primary_key, $options);

        $token = JWT::encode(
            $payload,
            $key,
            $alg
        );

        return new AuthJwtAttemptResult(
            token: $token,
            user: $user,
        );
    }

    /**
     * Build the JWT payload while preventing caller overrides of reserved claims.
     *
     * @param mixed $primary_key
     * @param array $options
     * @return array
     */
    protected function buildPayload(mixed $primary_key, array $options = []): array
    {
        foreach (self::RESERVED_CLAIMS as $claim) {
            if (array_key_exists($claim, $options)) {
                unset($options[$claim]);
            }
        }

        $now = time();
        $ttl = (int) $this->config->get(AuthConfig::JWT_TTL, 3600);
        $payload = [
            'id' => $primary_key,
            'sub' => (string) $primary_key,
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + $ttl,
            'jti' => bin2hex(random_bytes(16)),
        ];

        $issuer = $this->config->get(AuthConfig::JWT_ISSUER);
        $audience = $this->config->get(AuthConfig::JWT_AUDIENCE);

        if ($issuer) {
            $payload['iss'] = $issuer;
        }

        if ($audience) {
            $payload['aud'] = $audience;
        }

        return array_merge($payload, $options);
    }

    /**
     * Validate package-level issuer and audience constraints.
     *
     * @param object $payload
     * @return void
     */
    protected function validateClaims(object $payload): void
    {
        $issuer = $this->config->get(AuthConfig::JWT_ISSUER);
        $audience = $this->config->get(AuthConfig::JWT_AUDIENCE);

        if ($issuer && (($payload->iss ?? null) !== $issuer)) {
            throw new AuthJwtException('Invalid JWT issuer');
        }

        if (!$audience) {
            return;
        }

        $payload_audience = $payload->aud ?? null;
        $audiences = is_array($payload_audience) ? $payload_audience : [$payload_audience];

        if (!in_array($audience, $audiences, true)) {
            throw new AuthJwtException('Invalid JWT audience');
        }
    }
}
