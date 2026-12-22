<?php

declare(strict_types=1);

/**
 * Micro
 *
 * @copyright   Copryright (c) 2015-2026 gyselroth GmbH (https://gyselroth.com)
 * @license     MIT https://opensource.org/licenses/MIT
 */

namespace Micro\Auth;

interface AttributeMapInterface
{
    /**
     * Get attribute map.
     */
    public function getAttributeMap(): iterable;

    /**
     * Add custom mapper.
     */
    public function addMapper(string $type, \Closure $closure): self;

    /**
     * Prepare attributes.
     */
    public function map(array $data): array;
}
