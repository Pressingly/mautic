<?php

declare(strict_types=1);

use Mautic\CoreBundle\DependencyInjection\MauticCoreExtension;
use Mautic\UserBundle\EventListener\ApiUserSubscriber;
use Mautic\UserBundle\Security\Authentication\Token\Permissions\TokenPermissions;
use Mautic\UserBundle\Security\Authenticator\PluginAuthenticator;
use Mautic\UserBundle\Security\Authenticator\SsoAuthenticator;
use Mautic\UserBundle\Security\EntryPoint\MainEntryPoint;
use Mautic\UserBundle\Security\Provider\UserProvider;

use function Symfony\Component\DependencyInjection\Loader\Configurator\abstract_arg;

use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

use function Symfony\Component\DependencyInjection\Loader\Configurator\param;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

return function (ContainerConfigurator $configurator): void {
    $services = $configurator->services()
        ->defaults()
        ->autowire()
        ->autoconfigure()
        ->public();

    $excludes = [];

    $services->load('Mautic\\UserBundle\\', '../')
        ->exclude('../{'.implode(',', array_merge(MauticCoreExtension::DEFAULT_EXCLUDES, $excludes)).'}');

    // Security folder is excluded by DEFAULT_EXCLUDES, load OIDC separately
    // Exclude Client classes to prevent HTTP requests during container compilation
    $services->load('Mautic\\UserBundle\\Security\\OIDC\\', '../Security/OIDC/')
        ->exclude('../Security/OIDC/{DTO,Client}');

    $services->load('Mautic\\UserBundle\\Entity\\', '../Entity/*Repository.php')
        ->tag(Doctrine\Bundle\DoctrineBundle\DependencyInjection\Compiler\ServiceRepositoryCompilerPass::REPOSITORY_SERVICE_TAG);

    $services->set(Mautic\UserBundle\ApiPlatform\UserProcessor::class)
        ->args([
            service('api_platform.doctrine.orm.state.persist_processor'),
            service('security.user_password_hasher'),
        ])
        ->tag('api_platform.state_processor');

    $services->set('security.authenticator.mautic_sso', SsoAuthenticator::class)
        ->abstract()
        ->args([
            '$httpUtils'      => service('security.http_utils'),
            '$userProvider'   => abstract_arg('user provider'),
            '$successHandler' => abstract_arg('authentication success handler'),
            '$failureHandler' => abstract_arg('authentication failure handler'),
            '$options'        => abstract_arg('options'),
        ]);

    $services->set('security.authenticator.mautic_api', PluginAuthenticator::class)
        ->abstract()
        ->args([
            '$oAuth2' => service('fos_oauth_server.server'),
        ]);

    // mPass SSO. Settings come from the process env via %env(default::…)%, resolved per request —
    // never a Mautic config key (ConfigEnvVars maps those to MAUTIC_<KEY>) and never compiled in.
    $services->set(Mautic\UserBundle\Security\Mpass\ProxyIdentity::class)
        ->args([
            '$authType'           => '%env(default::AUTH_TYPE)%',
            '$defaultEmailDomain' => '%env(default::DEFAULT_EMAIL_DOMAIN)%',
            '$corporateId'        => '%env(default::SMB_CORPORATE_ID)%',
            '$edgeSecret'         => '%env(default::MPASS_EDGE_SECRET)%',
            '$edgeSecretFile'     => '%env(default::MPASS_EDGE_SECRET_FILE)%',
            '$allowAnyTenant'     => '%env(default::MPASS_ALLOW_ANY_TENANT)%',
            '$tokenVerifier'      => service(Mautic\UserBundle\Security\Mpass\MpassTokenVerifier::class),
        ]);
    $services->set(Mautic\UserBundle\Security\Mpass\MpassJwks::class)
        ->args([
            '$httpClient' => service(Symfony\Contracts\HttpClient\HttpClientInterface::class),
            '$cache'      => service('cache.app'),
        ]);
    $services->set(Mautic\UserBundle\Security\Mpass\MpassLogRedactor::class)->tag('monolog.processor');
    $services->set(Mautic\UserBundle\Security\Mpass\MpassLogThrottle::class)
        ->args([
            '$logger' => service('monolog.logger.mautic'),
            '$cache'  => service('cache.app'),
        ]);
    $services->set(Mautic\UserBundle\Security\Mpass\MpassTokenVerifier::class)
        ->args([
            '$cognitoIssuerUrl'  => '%env(default::MPASS_COGNITO_ISSUER_URL)%',
            '$cognitoRegion'     => '%env(default::COGNITO_AWS_REGION)%',
            '$cognitoUserPoolId' => '%env(default::COGNITO_USER_POOL_ID)%',
            '$tokenIssuerUrl'    => '%env(default::MPASS_TOKEN_ISSUER_URL)%',
            '$clientId'          => '%env(default::MPASS_OIDC_CLIENT_ID)%',
        ]);
    $services->set(Mautic\UserBundle\Security\Mpass\MpassOutboundGuard::class);
    $services->set(Mautic\UserBundle\Security\OIDC\Settings::class)
        ->factory([Mautic\UserBundle\Security\Mpass\MpassOidcSettings::class, 'create'])
        ->args([
            '$identity'                  => service(Mautic\UserBundle\Security\Mpass\ProxyIdentity::class),
            '$isEnabled'                 => '%mautic.open_id_is_enabled%',
            '$isRequired'                => '%mautic.open_id_is_required%',
            '$isUserRegistrationAllowed' => '%mautic.open_id_is_user_registration_allowed%',
            '$registeredUserRoleId'      => '%mautic.open_id_registered_user_role%',
        ]);
    $services->set(Mautic\UserBundle\Security\Authenticator\MpassProxyAuthenticator::class)
        ->arg('$defaultRole', '%env(default::MPASS_SSO_DEFAULT_ROLE)%')
        ->arg('$logger', service('monolog.logger.mautic'));
    $services->set(Mautic\UserBundle\EventListener\MpassLocalAuthGuard::class)
        ->args([
            '$portalUrl'        => '%env(default::LOGOUT_REDIRECT_URL)%',
            '$sessionFactory'   => service('session.factory'),
            '$rememberMePath'   => '%mautic.rememberme_path%',
            '$rememberMeDomain' => '%mautic.rememberme_domain%',
            '$logger'           => service('monolog.logger.mautic'),
        ]);
    $services->set(Mautic\UserBundle\Twig\MpassExtension::class)
        ->args([
            '$portalUrl' => '%env(default::LOGOUT_REDIRECT_URL)%',
        ]);

    $services->set(Mautic\UserBundle\Security\SAML\Helper::class);
    $services->set('security.token.permissions', TokenPermissions::class);

    $services->set(UserProvider::class);
    $services->alias('mautic.user.provider', UserProvider::class);

    $services->load('Mautic\\UserBundle\\Security\\EntryPoint\\', '../Security/EntryPoint/*.php');
    $services->load('Mautic\\UserBundle\\Security\\Authentication\\Token\\Permissions\\', '../Security/Authentication/Token/Permissions/*.php');

    $services->alias(Mautic\UserBundle\Entity\UserTokenRepositoryInterface::class, Mautic\UserBundle\Entity\UserTokenRepository::class);

    $services->alias('mautic.user.model.role', Mautic\UserBundle\Model\RoleModel::class);
    $services->alias('mautic.user.model.user', Mautic\UserBundle\Model\UserModel::class);
    $services->alias('mautic.user.repository.user_token', Mautic\UserBundle\Entity\UserTokenRepository::class);
    $services->alias('mautic.user.repository', Mautic\UserBundle\Entity\UserRepository::class);
    $services->alias('mautic.permission.repository', Mautic\UserBundle\Entity\PermissionRepository::class);
    $services->alias('mautic.user.model.password_strength_estimator', Mautic\UserBundle\Model\PasswordStrengthEstimatorModel::class);
    $services->get(Mautic\UserBundle\Form\Validator\Constraints\NotWeakValidator::class)->tag('validator.constraint_validator');

    $services->load('Mautic\\UserBundle\\Security\\SAML\Store\\Request\\', '../Security/SAML/Store/Request/*.php');
    $services->get(Mautic\UserBundle\Security\SAML\Store\Request\RequestStateStore::class)
        ->arg('$prefix', '%lightsaml.store.request_session_prefix%')
        ->arg('$suffix', '%lightsaml.store.request_session_sufix%');
    $services->get(MainEntryPoint::class)->arg('$samlEnabled', '%env(MAUTIC_SAML_ENABLED)%');
    $services->get(ApiUserSubscriber::class)->arg('$userProvider', service('security.user_providers'));

    // Below are fixes for autowiring of SAML SpBundle.
    $services->alias(LightSaml\SymfonyBridgeBundle\Bridge\Container\BuildContainer::class, 'lightsaml.container.build');
    $services->load('LightSaml\\SpBundle\\Controller\\', '%kernel.project_dir%/vendor/javer/sp-bundle/src/LightSaml/SpBundle/Controller/*.php')
        ->tag('controller.service_arguments');

    $services->set(Mautic\UserBundle\EventListener\LogoutListener::class);

    $services->set('mautic.security.saml.username_mapper', Mautic\UserBundle\Security\SAML\User\UserMapper::class)
        ->arg('$attributes', ['email' => param('mautic.saml_idp_email_attribute'), 'username' => param('mautic.saml_idp_username_attribute'), 'firstname' => param('mautic.saml_idp_firstname_attribute'), 'lastname' => param('mautic.saml_idp_lastname_attribute')]);
    $services->alias(Mautic\UserBundle\Security\SAML\User\UserMapper::class, 'mautic.security.saml.username_mapper');
    $services->set('mautic.user.manager', Doctrine\ORM\EntityManager::class)
        ->factory([service('doctrine'), 'getManagerForClass'])
        ->args([Mautic\UserBundle\Entity\User::class]);
    $services->alias(Doctrine\ORM\EntityManager::class, 'mautic.user.manager');
    $services->set('mautic.permission.manager', Doctrine\ORM\EntityManager::class)
        ->factory([service('doctrine'), 'getManagerForClass'])
        ->args([Mautic\UserBundle\Entity\Permission::class]);
    $services->alias(Doctrine\ORM\EntityManager::class, 'mautic.permission.manager');
    $services->set('mautic.security.saml.entity_descriptor_provider', LightSaml\Builder\EntityDescriptor\SimpleEntityDescriptorBuilder::class)
        ->factory([Mautic\UserBundle\Security\SAML\EntityDescriptorProviderFactory::class, 'build'])
        ->args([param('lightsaml.own.entity_id'), service('router'), param('lightsaml.route.login_check'), service('lightsaml.own.credential_store')]);
    $services->alias(LightSaml\Builder\EntityDescriptor\SimpleEntityDescriptorBuilder::class, 'mautic.security.saml.entity_descriptor_provider');
    $services->set('mautic.user.fixture.role', Mautic\UserBundle\DataFixtures\ORM\LoadRoleData::class)->tag(Doctrine\Bundle\FixturesBundle\DependencyInjection\CompilerPass\FixturesCompilerPass::FIXTURE_TAG);
    $services->alias(Mautic\UserBundle\DataFixtures\ORM\LoadRoleData::class, 'mautic.user.fixture.role');
    $services->set('mautic.user.fixture.user', Mautic\UserBundle\DataFixtures\ORM\LoadUserData::class)->tag(Doctrine\Bundle\FixturesBundle\DependencyInjection\CompilerPass\FixturesCompilerPass::FIXTURE_TAG);
    $services->alias(Mautic\UserBundle\DataFixtures\ORM\LoadUserData::class, 'mautic.user.fixture.user');
    $services->set('mautic.security.saml.credential_store', Mautic\UserBundle\Security\SAML\Store\CredentialsStore::class)
        ->arg('$entityId', param('mautic.saml_idp_entity_id'))
        ->tag('lightsaml.own_credential_store');
    $services->alias(Mautic\UserBundle\Security\SAML\Store\CredentialsStore::class, 'mautic.security.saml.credential_store');
    $services->set('mautic.security.saml.trust_store', Mautic\UserBundle\Security\SAML\Store\TrustOptionsStore::class)
        ->arg('$entityId', param('mautic.saml_idp_entity_id'))
        ->tag('lightsaml.trust_options_store');
    $services->alias(Mautic\UserBundle\Security\SAML\Store\TrustOptionsStore::class, 'mautic.security.saml.trust_store');
    $services->set('mautic.security.saml.user_creator', Mautic\UserBundle\Security\SAML\User\UserCreator::class)
        ->arg('$defaultRole', param('mautic.saml_idp_default_role'));
    $services->alias(Mautic\UserBundle\Security\SAML\User\UserCreator::class, 'mautic.security.saml.user_creator');

    $services->set(Mautic\UserBundle\Security\Authentication\AuthenticationHandler::class);
    $services->alias('mautic.security.authentication_handler', Mautic\UserBundle\Security\Authentication\AuthenticationHandler::class);

    $services->set('mautic.security.saml.entity_descriptor_store', Mautic\UserBundle\Security\SAML\Store\EntityDescriptorStore::class)->tag('lightsaml.idp_entity_store');

    $services->set('mautic.security.saml.id_store', Mautic\UserBundle\Security\SAML\Store\IdStore::class);

    $services->set(Mautic\UserBundle\Security\UserTokenSetter::class);
    $services->alias('mautic.security.logout_handler', Mautic\UserBundle\EventListener\LogoutListener::class)
        ->deprecate('mautic/mautic', '7.2', 'The "%alias_id%" service alias is deprecated. Use the "'.Mautic\UserBundle\EventListener\LogoutListener::class.'" service instead.');
    $services->alias('mautic.security.user_token_setter', Mautic\UserBundle\Security\UserTokenSetter::class)
        ->deprecate('mautic/mautic', '7.2', 'The "%alias_id%" service alias is deprecated. Use the "'.Mautic\UserBundle\Security\UserTokenSetter::class.'" service instead.');

    $services->set('mautic.user.model.user_token_service', Mautic\UserBundle\Model\UserToken\UserTokenService::class);

    // Decorate the form_login class to ensure no user enumeration can
    // happen via timing attacks.
    $services->set('mautic.security.authenticator.form_login.decorator', Mautic\UserBundle\Security\TimingSafeFormLoginAuthenticator::class)
        ->decorate('security.authenticator.form_login.main')
        ->args([
            service('.inner'),
            service('mautic.user.provider'),
            service('security.password_hasher_factory'),
            [], // This will be replaced by the compiler pass
        ]);
};
