<?php

declare(strict_types=1);

/**
 * Micro
 *
 * @copyright   Copryright (c) 2015-2026 gyselroth GmbH (https://gyselroth.com)
 * @license     MIT https://opensource.org/licenses/MIT
 */

namespace Micro\Auth;

use Micro\Auth\Adapter\AdapterInterface;

interface IdentityInterface
{
    /**
     * Get attribute map.
     *
     * @return AttributeMap
     */
    public function getAttributeMap(): AttributeMapInterface;

    /**
     * Get adapter.
     */
    public function getAdapter(): AdapterInterface;

    /**
     * Get identity.
     */
    public function getIdentifier(): string;

    /**
     * Get identity attributes.
     */
    public function getAttributes(): array;
}
