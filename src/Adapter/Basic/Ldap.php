<?php

declare(strict_types=1);

/**
 * Micro
 *
 * @copyright   Copryright (c) 2015-2026 gyselroth GmbH (https://gyselroth.com)
 * @license     MIT https://opensource.org/licenses/MIT
 */

namespace Micro\Auth\Adapter\Basic;

use Micro\Auth\Adapter\AdapterInterface;
use Micro\Auth\IdentityInterface;
use Micro\Auth\Ldap\Connection as LdapServer;
use Micro\Auth\Ldap\Exception as LdapException;
use Psr\Log\LoggerInterface;

class Ldap extends AbstractBasic
{
    /**
     * Ldap.
     *
     * @var LdapServer
     */
    protected $ldap;

    /**
     * Account filter.
     *
     * @var string
     */
    protected $account_filter = '(uid=%s)';

    /**
     * Logger.
     *
     * @var LoggerInterface
     */
    protected $logger;

    /**
     * Uri.
     *
     * @var string
     */
    protected $uri = 'ldap://127.0.0.1:389';

    /**
     * Binddn.
     *
     * @var string
     */
    protected $binddn;

    /**
     * Bindpw.
     *
     * @var string
     */
    protected $bindpw;

    /**
     * Basedn.
     *
     * @var string
     */
    protected $basedn = '';

    /**
     * tls.
     *
     * @var bool
     */
    protected $tls = false;

    /**
     *  Options.
     *
     * @var array
     */
    protected $options = [];

    /**
     * Init.
     */
    public function __construct(LdapServer $ldap, LoggerInterface $logger, ?iterable $config = null, ?iterable $ldap_options = null)
    {
        parent::__construct($logger);
        $this->ldap = $ldap;
        $this->setLdapOptions($ldap_options);
        $this->setOptions($config);
        $this->setup();
    }

    /**
     * {@inheritdoc}
     */
    protected function setup(): AdapterInterface
    {
        $this->logger->debug('connect to ldap server ['.$this->uri.']', [
            'category' => static::class,
        ]);

        if (null === $this->binddn) {
            $this->logger->warning('no binddn set for ldap connection, you should avoid anonymous bind', [
                'category' => static::class,
            ]);
        }

        if (false === $this->tls && 'ldaps' !== substr($this->uri, 0, 5)) {
            $this->logger->warning('neither tls nor ldaps enabled for ldap connection, it is strongly reccommended to encrypt ldap connections', [
                'category' => static::class,
            ]);
        }

        $this->ldap->connect($this->uri);

        foreach ($this->options as $opt => $value) {
            $this->ldap->setOption(constant($opt), $value);
        }

        if (true === $this->tls) {
            $this->ldap->startTls();
        }

        $this->logger->info('bind to ldap server ['.$this->uri.'] with binddn ['.$this->binddn.']', [
            'category' => static::class,
        ]);

        $this->ldap->bind($this->binddn, $this->bindpw);

        return $this;
    }

    /**
     * {@inheritdoc}
     */
    public function setOptions(?iterable $config = null): AdapterInterface
    {
        if (null === $config) {
            return $this;
        }

        foreach ($config as $option => $value) {
            switch ($option) {
                case 'account_filter':
                    $this->{$option} = $value;
                    unset($config[$option]);

                    break;
            }
        }

        parent::setOptions($config);

        return $this;
    }

    /**
     * Set ldap options.
     */
    public function setLdapOptions(?iterable $config = null): AdapterInterface
    {
        if (null === $config) {
            return $this;
        }

        foreach ($config as $option => $value) {
            switch ($option) {
                case 'options':
                    $this->options = $value;
                    unset($config[$option]);

                    break;
                case 'uri':
                case 'binddn':
                case 'bindpw':
                case 'basedn':
                case 'account_filter':
                    $this->{$option} = (string) $value;
                    unset($config[$option]);

                    break;
                case 'tls':
                    $this->tls = (bool) $value;
                    unset($config[$option]);

                    break;
                default:
                    throw new \InvalidArgumentException('invalid ldap option '.$option.' given');
            }
        }

        return $this;
    }

    /**
     * LDAP Auth.
     */
    public function plainAuth(
        string $username,
        #[\SensitiveParameter]
        string $password,
    ) {
        // An empty password results in an unauthenticated bind (RFC 4513 5.1.2),
        // which many servers (including Active Directory) report as success.
        if ('' === $username || '' === $password) {
            $this->logger->warning('empty username or password given, reject authentication', [
                'category' => static::class,
            ]);

            return null;
        }

        $esc_username = ldap_escape($username, '', LDAP_ESCAPE_FILTER);
        $filter = htmlspecialchars_decode(sprintf($this->account_filter, $esc_username));
        $entries = $this->ldap->search($this->basedn, $filter, ['dn', $this->identity_attribute]);

        if (0 === count($entries)) {
            $this->logger->warning("no object found with ldap filter [{$filter}]", [
                'category' => static::class,
            ]);

            return null;
        }
        if (count($entries) > 1) {
            $this->logger->warning("more than one object found with ldap filter [{$filter}]", [
                'category' => static::class,
            ]);

            return null;
        }

        $dn = $entries[0]['dn'];
        $this->logger->info("found ldap user [{$dn}] with filter [{$filter}]", [
            'category' => static::class,
        ]);

        try {
            $this->ldap->bind($dn, $password);
        } catch (LdapException $e) {
            if (LdapException::INVALID_CREDENTIALS !== $e->getCode()) {
                throw $e;
            }

            $this->logger->info("bind ldap user [{$dn}] failed, invalid credentials", [
                'category' => static::class,
            ]);

            return null;
        } finally {
            // Switch back to the service account, further searches (getAttributes())
            // must not depend on the permissions of the authenticated user.
            $this->ldap->bind($this->binddn, $this->bindpw);
        }

        $this->logger->info("bind ldap user [{$dn}] succeeded", [
            'category' => static::class,
        ]);

        return $this->prepareRawObject($entries[0]);
    }

    /**
     * Get attributes.
     */
    public function getAttributes(IdentityInterface $identity): array
    {
        $search = array_column($this->map, 'attr');
        $filter = htmlspecialchars_decode(sprintf($this->account_filter, $identity->getIdentifier()));

        $this->logger->debug("fetch ldap object attributes with [$filter]", [
            'category' => static::class,
        ]);

        $entries = $this->ldap->search($this->basedn, $filter, $search);

        if (1 !== count($entries)) {
            $this->logger->warning('expected exactly one ldap object with filter ['.$filter.'], found '.count($entries), [
                'category' => static::class,
            ]);

            return [];
        }

        $attributes = $entries[0];

        $this->logger->info('received ldap object attributes', [
            'category' => static::class,
            'params' => $attributes,
        ]);

        return $this->prepareRawObject($attributes);
    }

    /**
     * Prepare object.
     */
    protected function prepareRawObject(array $result): array
    {
        $object = [];
        foreach ($result as $key => $attr) {
            if ('count' === $key) {
                continue;
            }
            if ('dn' === $key) {
                $object['entrydn'] = $attr;
            } elseif (!is_int($key)) {
                if (1 === $attr['count']) {
                    if (preg_match('~[^\x20-\x7E\t\r\n]~', $attr[0]) > 0) {
                        $object[$key] = base64_encode($attr[0]);
                    } else {
                        $object[$key] = $attr[0];
                    }
                } else {
                    $val = $attr;
                    unset($val['count']);

                    foreach ($val as $v) {
                        if (preg_match('~[^\x20-\x7E\t\r\n]~', $v) > 0) {
                            $object[$key][] = base64_encode($v);
                        } else {
                            $object[$key][] = $v;
                        }
                    }
                }
            }
        }

        return $object;
    }
}
