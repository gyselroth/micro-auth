<?php

declare(strict_types=1);

/**
 * Micro
 *
 * @copyright   Copryright (c) 2015-2026 gyselroth GmbH (https://gyselroth.com)
 * @license     MIT https://opensource.org/licenses/MIT
 */

namespace Micro\Auth\Ldap;

/**
 * Exception code is the ldap result code (ldap_errno()), e.g. 49 invalid credentials.
 */
class Exception extends \RuntimeException
{
    /**
     * LDAP result code: invalid credentials.
     */
    public const INVALID_CREDENTIALS = 49;
}
