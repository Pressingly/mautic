<?php

declare(strict_types=1);

namespace Mautic\UserBundle\Security\Mpass;

use Mautic\UserBundle\Security\OIDC\Settings;

/**
 * Upstream's OpenID Connect settings, reported as disabled under SSO: mPass is the only sign-in,
 * and "OIDC required" would send every mPass session to a gated route.
 */
final class MpassOidcSettings
{
    public static function create(
        ProxyIdentity $identity,
        bool $isEnabled,
        bool $isRequired,
        bool $isUserRegistrationAllowed,
        ?int $registeredUserRoleId = null,
    ): Settings {
        if ($identity->isSso()) {
            return new Settings(false, false, false, $registeredUserRoleId);
        }

        return new Settings($isEnabled, $isRequired, $isUserRegistrationAllowed, $registeredUserRoleId);
    }
}
