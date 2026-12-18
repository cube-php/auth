<?php

namespace Cube\Packages\Auth;

readonly class AuthConfig
{
    public const COMBINATION = 'combinations';

    /**
     * @var string Authentication failed error message
     */
    public const ERROR_MESSAGE = 'error_msg';

    /**
     * @var string Password has method
     */
    public const HASH_METHOD = 'hash_method';

    /**
     * @var string User model class
     */
    public const MODEL = 'instance';

    /**
     * @var string Auth Json Web Token config
     */
    public const JWT = 'json_web_token';

    /**
     * @var string No. of days cookie will expire
     */
    public const COOKIE_EXPIRY = 'cookie_expiry_days';

    /**
     * @var string Cookie hash key
     */
    public const COOKIE_HASH_KEY = 'cookie_hash_key';

    /**
     * @var string Cookie secure flag
     */
    public const COOKIE_SECURE = 'cookie_secure';

    /**
     * @var string Cookie same-site policy
     */
    public const COOKIE_SAMESITE = 'cookie_samesite';

    /**
     * @var string Cookie domain
     */
    public const COOKIE_DOMAIN = 'cookie_domain';

    /**
     * @var string JWT token lifetime in seconds
     */
    public const JWT_TTL = 'jwt_ttl';

    /**
     * @var string JWT issuer
     */
    public const JWT_ISSUER = 'jwt_issuer';

    /**
     * @var string JWT audience
     */
    public const JWT_AUDIENCE = 'jwt_audience';
}
