<?php

declare(strict_types=1);

namespace Mautic\UserBundle\EventListener;

use Mautic\ConfigBundle\ConfigEvents;
use Mautic\ConfigBundle\Event\ConfigEvent;
use Mautic\UserBundle\Security\Mpass\ProxyIdentity;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

/**
 * Under SSO, saves upstream's OpenID Connect switches as off. Runs before UserBundle's
 * ConfigSubscriber, which would otherwise fetch the provider's discovery document on save.
 */
final readonly class MpassOidcConfigGuard implements EventSubscriberInterface
{
    private const OIDC_SWITCHES = ['open_id_is_enabled', 'open_id_is_required', 'open_id_is_user_registration_allowed'];

    public function __construct(private ProxyIdentity $identity)
    {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            ConfigEvents::CONFIG_PRE_SAVE => ['keepOidcOff', 1],
        ];
    }

    public function keepOidcOff(ConfigEvent $event): void
    {
        $userConfig = $event->getConfig('userconfig');
        if (!$this->identity->isSso() || [] === $userConfig) {
            return;
        }

        $event->setConfig([...$userConfig, ...array_fill_keys(self::OIDC_SWITCHES, 0)], 'userconfig');
    }
}
