<?php

require_once dirname(__DIR__) . '/vendor/autoload.php';

use Cube\App\App;
use Cube\Http\Request;
use Cube\Interfaces\ModelInterface;
use Cube\Misc\Collection;
use Cube\Packages\Auth\AuthConfig;

function bindAuthConfig(array $config): void
{
    $app = (new ReflectionClass(App::class))->newInstanceWithoutConstructor();
    $caches = new ReflectionProperty(App::class, 'caches');
    $caches->setValue($app, [
        'config' => [
            'auth' => $config,
            'app' => [
                'session' => [
                    'handler' => 'array',
                    'lifetime' => 120,
                    'lottery' => [100, 100],
                    'secure' => true,
                    'httponly' => true,
                    'samesite' => 'Strict',
                ],
            ],
        ],
    ]);

    app()->singleton(App::class, fn() => $app);
    $instances = new ReflectionProperty(app(), 'singletonInstances');
    $values = $instances->getValue(app());
    $values[App::class] = $app;
    $instances->setValue(app(), $values);
}

function bindAuthRequest(Request $request): void
{
    app()->singleton(Request::class, fn() => $request);
    $instances = new ReflectionProperty(app(), 'singletonInstances');
    $values = $instances->getValue(app());
    $values[Request::class] = $request;
    $instances->setValue(app(), $values);
}

function authTestConfig(array $overrides = []): array
{
    return array_merge([
        AuthConfig::MODEL => AuthTestUser::class,
        AuthConfig::JWT => ['key' => str_repeat('test-secret-', 3), 'alg' => 'HS256'],
        AuthConfig::JWT_TTL => 600,
        AuthConfig::JWT_ISSUER => 'https://issuer.example.test',
        AuthConfig::JWT_AUDIENCE => 'auth-api',
        AuthConfig::COOKIE_HASH_KEY => str_repeat('remember-key-', 3),
        AuthConfig::ERROR_MESSAGE => 'Invalid credentials',
        AuthConfig::HASH_METHOD => fn(string $input, string $hash): bool => $input === $hash,
        AuthConfig::COMBINATION => [
            'secret_key' => 'password',
            'fields' => ['email' => fn(string $value): bool => str_contains($value, '@')],
        ],
    ], $overrides);
}

final class AuthTestUser implements ModelInterface
{
    public static array $users = [];

    public function __construct(public int $id, public string $email, public string $password) {}

    public static function find(int|string $primary_key) { return self::$users[(string) $primary_key] ?? null; }
    public static function findBy(string $field, mixed $value) { foreach (self::$users as $user) { if ($user->{$field} === $value) return $user; } return null; }
    public static function getPrimaryKey() { return 'id'; }
    public static function all(?array $order = null, ?array $opts = null) { return []; }
    public static function createEntry(array $entry) {}
    public static function delete(): \Cube\Modules\Db\DBDelete { throw new RuntimeException('Not used in auth tests.'); }
    public static function findAllBy(string $field, mixed $value, ?array $order = null, ?array $params = null) { return []; }
    public static function findByPrimaryKey(int|string $primary_key) { return self::find($primary_key); }
    public static function findByPrimaryKeyAndRemove(int|string $primary_key) {}
    public static function findByPrimaryKeyAndUpdate(int|string $primary_key, array $update) {}
    public static function findOrFail(int|string $primary_key, callable $failed): ?self { return self::find($primary_key); }
    public static function findByOrFail(string $field, mixed $value, callable $failed): ?self { return self::findBy($field, $value); }
    public static function fromData(string $classname, object $data) {}
    public static function getCount() { return count(self::$users); }
    public static function getCountBy(string $field, mixed $value) { return 0; }
    public static function getCountQuery() {}
    public static function getFirst(?string $field = null): ?self { return null; }
    public static function getLast(?string $field = null): ?self { return null; }
    public static function query(): \Cube\Modules\Db\DBTable { throw new RuntimeException('Not used in auth tests.'); }
    public static function select(...$args): \Cube\Modules\Db\DBSelect { throw new RuntimeException('Not used in auth tests.'); }
    public static function search(string $field, mixed $keyword, ?int $limit = null, ?int $offset = null) { return []; }
    public static function sum(string $field) { return 0; }
    public function save(): bool { return true; }
    public function relation(string $model, ?string $field = null, ?string $name = null) {}
    public function relations(string $model, ?string $field = null, ?string $name = null) {}
    public function lazyRelation(string $model, string $field, ?string $name = null) {}
    public function lazyRelations(string $model, string $field, ?string $name = null) {}
    public function data(): array { return []; }
    public function remove() {}
}

function makeAuthRequest(string $authorization): \Cube\Http\Request
{
    return new \Cube\Http\Request(
        new Collection([
            'request_method' => 'GET',
            'http_authorization' => $authorization,
        ]),
        new Collection(),
        new Collection(),
        new Collection(),
        new Collection(),
        new Collection(),
    );
}
