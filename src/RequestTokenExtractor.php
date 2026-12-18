<?php

namespace Cube\Packages\Auth;

use Cube\Http\Request;
use Cube\Packages\Auth\Exceptions\AuthException;

/**
 * Extracts typed Authorization header tokens from a request.
 */
class RequestTokenExtractor
{
    /**
     * Return the token portion of an Authorization header.
     *
     * @param AuthTokenType $type
     * @param Request|null $request
     * @return string
     */
    public static function getTokenFromRequest(AuthTokenType $type, ?Request $request = null): string
    {
        $request = $request ?? app(Request::class);
        $header = $request->getServer()->get('http_authorization');

        if (!$header) {
            throw new AuthException('Authorization header not found');
        }

        $specified_type = preg_quote($type->value, '/');

        if (!preg_match('/^' . $specified_type . '\s+(.+)$/i', trim($header), $matches)) {
            throw new AuthException('Invalid authorization type');
        }

        $token = trim($matches[1]);

        if (!$token) {
            throw new AuthException('Authorization token not found');
        }

        return $token;
    }
}
