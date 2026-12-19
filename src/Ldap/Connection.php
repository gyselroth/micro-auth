<?php

declare(strict_types=1);

/**
 * Micro
 *
 * @copyright   Copryright (c) 2015-2026 gyselroth GmbH (https://gyselroth.com)
 * @license     MIT https://opensource.org/licenses/MIT
 */

namespace Micro\Auth\Ldap;

use LDAP\Connection as NativeConnection;
use LDAP\Result as NativeResult;
use Micro\Auth\Ldap\Exception\NotConnected;

/**
 * Thin wrapper around the native ext-ldap functions (PHP >= 8.1).
 * Replaces dreamscapes/ldap-core (not PHP 8.1+ compatible).
 */
class Connection
{
    /**
     * Page size used for paged searches.
     */
    public const DEFAULT_PAGE_SIZE = 500;

    /**
     * Native connection.
     *
     * @var null|NativeConnection
     */
    protected $link;

    /**
     * Page size.
     *
     * @var int
     */
    protected $page_size;

    public function __construct(int $page_size = self::DEFAULT_PAGE_SIZE)
    {
        $this->page_size = $page_size;
    }

    /**
     * Initialize connection (does not contact the server yet).
     */
    public function connect(string $uri): self
    {
        $this->close();

        $link = ldap_connect($uri);
        if ($link === false) {
            throw new Exception('invalid ldap uri ['.$uri.'] given');
        }

        $this->link = $link;

        // ext-ldap defaults to protocol version 2, which most servers reject.
        // Can be overridden with setOption() afterwards.
        ldap_set_option($link, LDAP_OPT_PROTOCOL_VERSION, 3);

        return $this;
    }

    public function isConnected(): bool
    {
        return $this->link !== null;
    }

    public function setOption(int $option, $value): self
    {
        $this->check(@ldap_set_option($this->link(), $option, $value), 'ldap_set_option');

        return $this;
    }

    public function startTls(): self
    {
        $this->check(@ldap_start_tls($this->link()), 'ldap_start_tls');

        return $this;
    }

    public function bind(
        ?string $binddn = null,
        #[\SensitiveParameter]
        ?string $bindpw = null
    ): self
    {
        $this->check(@ldap_bind($this->link(), $binddn, $bindpw), 'ldap_bind');

        return $this;
    }

    /**
     * Subtree search using the paged results control.
     * Returns a list of entries in ldap_get_entries() format, without the "count" key.
     */
    public function search(string $basedn, string $filter, ?array $attributes = []): array
    {
        $attributes = $attributes ?? [];
        $entries = [];
        $cookie = '';

        do {
            $controls = [[
                'oid' => LDAP_CONTROL_PAGEDRESULTS,
                'iscritical' => false,
                'value' => ['size' => $this->page_size, 'cookie' => $cookie],
            ]];

            $result = @ldap_search($this->link(), $basedn, $filter, $attributes, 0, -1, -1, LDAP_DEREF_NEVER, $controls);
            $this->check($result instanceof NativeResult, 'ldap_search');

            $response_controls = [];
            $errcode = 0;
            $this->check(ldap_parse_result($this->link(), $result, $errcode, $matched_dn, $errmsg, $referrals, $response_controls), 'ldap_parse_result');

            if ($errcode !== 0) {
                throw new Exception('ldap_search failed: '.($errmsg ?: ldap_err2str($errcode)), $errcode);
            }

            $page = ldap_get_entries($this->link(), $result);
            ldap_free_result($result);

            if ($page !== false) {
                unset($page['count']);
                foreach ($page as $entry) {
                    $entries[] = $entry;
                }
            }

            $cookie = $response_controls[LDAP_CONTROL_PAGEDRESULTS]['value']['cookie'] ?? '';
        } while ($cookie !== null && $cookie !== '');

        return $entries;
    }

    public function add(string $dn, array $entry): self
    {
        $this->check(@ldap_add($this->link(), $dn, $entry), 'ldap_add', $dn);

        return $this;
    }

    public function modifyBatch(string $dn, array $modifications): self
    {
        if ($modifications === []) {
            return $this;
        }

        $this->check(@ldap_modify_batch($this->link(), $dn, array_values($modifications)), 'ldap_modify_batch', $dn);

        return $this;
    }

    public function rename(string $dn, string $new_rdn, ?string $new_parent = null, bool $delete_old_rdn = true): self
    {
        $this->check(@ldap_rename($this->link(), $dn, $new_rdn, $new_parent, $delete_old_rdn), 'ldap_rename', $dn);

        return $this;
    }

    public function delete(string $dn): self
    {
        $this->check(@ldap_delete($this->link(), $dn), 'ldap_delete', $dn);

        return $this;
    }

    public function close(): self
    {
        if ($this->link !== null) {
            @ldap_unbind($this->link);
            $this->link = null;
        }

        return $this;
    }

    protected function link(): NativeConnection
    {
        if ($this->link === null) {
            throw new NotConnected('ldap connection not established, call connect() first');
        }

        return $this->link;
    }

    /**
     * Throw with the ldap error code (e.g. 32 no such object, 68 already exists).
     */
    protected function check(bool $success, string $operation, ?string $dn = null): void
    {
        if ($success) {
            return;
        }

        $errno = ldap_errno($this->link());
        $message = $operation.' failed: '.ldap_error($this->link());

        if ($dn !== null) {
            $message .= ' ['.$dn.']';
        }

        ldap_get_option($this->link(), LDAP_OPT_DIAGNOSTIC_MESSAGE, $diagnostic);
        if (is_string($diagnostic) && $diagnostic !== '') {
            $message .= ' ('.$diagnostic.')';
        }

        throw new Exception($message, $errno);
    }
}
