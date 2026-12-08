# DDNS Handler for caddy

This module implements a handler capable of processing [Dyn-style DDNS update requests](https://help.dyn.com/perform-update.html), which many routers support natively and can be used to monitor LAN or WAN IP addresses and update DNS records accordingly.

It uses the DNS provider modules from [`caddy-dns`](https://github.com/caddy-dns) to update the requested DNS records. Providers can be configured directly in the `ddns` directive. If no providers are configured there (or the `providers` block is left empty), the handler looks for globally configured DNS providers and providers configured in Caddy's `tls` directive. This lets you either define providers specifically for DDNS or reuse providers configured globally or for TLS. To determine which records can be modified, the underlying `libdns` provider must implement the [`libdns.ZoneLister`](https://github.com/libdns/libdns/blob/master/libdns.go#L250) interface.

The `ddns` directive accepts an optional request path. If omitted, the handler uses `/nic/update`:

```caddyfile
ddns {
    # configuration
}
```

You can also specify a custom path explicitly:

```caddyfile
ddns /nic/update {
    # configuration
}
```

For providers that do **not** implement `ZoneLister`, a [wrapper](./wrapped.go) is included to provide compatible zone-listing functionality, ensuring consistent behavior across all supported providers.

## IP Resolvin

The handler will first check if the query parameter `myip` exists. If it is missing or cannot be parsed as a valid IP address, it will fall back to the client’s `address`.

When running behind a proxy, the client’s remote address may belong to the proxy and therefore be invalid. To handle this, there are two options: `trusted_remotes` and `no_local_ip`.

* `trusted_remotes` allows you to define a list of trusted IP ranges whose `X-Forwarded-For` headers will be validated.
* `no_local_ip` ensures that only a public IP is returned. If no valid IP can be resolved, it will return the machine’s public IP.

For example, if you are running behind a local proxy:

```caddyfile
ddns /nic/update {
    trusted_remotes 127.0.0.1/8
    ...
}
```

This configuration trusts the `X-Forwarded-For` header for requests from `127.0.0.1`. In some cases, this may resolve to a local IP, which can be acceptable. In scenarios where only a public IP should be used, enabling `no_local_ip` guarantees that the returned IP is public.

## Authorisation

Because clients expect a `badauth` response **with a 200 HTTP status** when authentication fails, we cannot rely on the standard `basic_auth` directive. Instead, the handler uses a simple username-password map to authenticate incoming requests.

For example:

```caddyfile
example.com {

    tls {
        dns mijnhost <APIKEY>
    }

    ddns /nic/update {
        users {
            foo bar
        }
        providers {
            mijnhost <APIKEY>
            ...
        }
    }
}
```

With this configuration:

```bash
~/ curl 'https://example.com/nic/update?hostname=foo.example.com&myip=127.0.0.1'
badauth
```

When providing valid credentials:

```bash
~/ curl 'https://foo:bar@example.com/nic/update?hostname=foo.example.com&myip=127.0.0.1'
nochg 127.0.0.1
```

This approach ensures compatibility with Dyn-style DDNS clients while allowing per-user authentication.

## DNS Providers

You can define providers directly in the `ddns` directive using its `providers` block. These providers are used for DDNS requests. If the block is omitted or left empty, the handler looks up the globally configured DNS providers (including the default DNS provider) and the providers configured in the site's `tls` directive. In this way, you can either use custom providers dedicated to DDNS or reuse providers that are already configured globally or for TLS.

For example, to define a provider specifically for DDNS:

```caddyfile
ddns {
    providers {
        mijnhost <APIKEY>
    }
}
```

To use the globally or TLS-configured providers instead, omit the `providers` block or leave it empty:

```caddyfile
ddns {
    # Uses globally configured DNS providers and providers from the tls directive.
}
```

Providers used by the DDNS handler must support listing the zones they can manage through the `libdns.ZoneLister` interface. If a globally configured DNS provider does **not** implement `libdns.ZoneLister`, the handler wraps it in the static-zone wrapper and uses the configured subjects as its zone list. This allows the provider to be used for DDNS requests even though it cannot list its own zones.

There is one limitation: a global provider that does not implement `libdns.ZoneLister` will not be used if no subjects are defined, because the handler has no zones to supply to the wrapper.

You can also configure the static-zone wrapper explicitly:

For example:

```caddyfile
ddns.static_zones {
    provider <provider_name>
    zones    bar.com foo.com
}
```

With this configuration, the wrapped provider will be called whenever a request comes in for hostnames in the `bar.com` or `foo.com` zones.

## Build with xcaddy
```
$ xcaddy build --with github.com/pbergman/caddy-ddns
```

##  Config (Caddyfile)
```
example.com {

    tls {
        dns mijnhost <APIKEY>
    }

    ddns /nic/update {
        users {
            foo bar
        }
        providers {
            mijnhost <APIKEY>
            ....
        }
    }
}
```

or with static zones

```
example.com {

    tls {
        dns mijnhost <APIKEY>
    }

    ddns /nic/update {
        providers {
            ddns.static_zones {
                provider mijnhost APIKEY
                zones    example.nl foo.com
            }
        }
    }
}

```

### Example Configuration (Vyatta / EdgeOS)

For EdgeRouters or any operating system based on **Vyatta OS**, the following commands configure the DDNS client to update the DNS records for the domains `bar.example.com` and `foo.example.com` using the ip on network interface **`eth1`**.

```bash
configure
set service dns dynamic interface eth1 service custom-caddy_ddns host-name bar.example.com
set service dns dynamic interface eth1 service custom-caddy_ddns host-name foo.example.com
set service dns dynamic interface eth1 service custom-caddy_ddns protocol dyndns2
set service dns dynamic interface eth1 service custom-caddy_ddns login foo
set service dns dynamic interface eth1 service custom-caddy_ddns password bar
set service dns dynamic interface eth1 service custom-caddy_ddns server example.com
commit; save; exit
```

#### Force an update

To manually trigger an update of the DDNS records for `eth1`, run:

```bash
update dns dynamic interface eth1
```

#### Show DDNS Status

To check the current DDNS status and update timestamps, run:

```bash
show dns dynamic status
```
