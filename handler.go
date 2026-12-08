package dyndns_handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"unsafe"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"
	"go.uber.org/zap"
)

type Handler struct {

	// The provider configurations with which will be used
	// to update records incoming request.
	ProvidersRaw []json.RawMessage `json:"providers,omitempty" caddy:"namespace=dns.providers inline_key=name"`

	// List of trusted remotes which will be used to determine
	// the client ip based on x-forwarded-for header
	TrustedRemotes *IPPrefixList `json:"trusted_remotes"`

	// When true, we only satisfy by a public ip when trying
	// to determine the client ip. This means when no ip is
	// found, it will try to resolve "this" remote ip
	NoLocalIp bool `json:"no_local_ip"`

	// Because https://help.dyn.com/return-codes.html specifies
	// that we return "badauth" (with status 200) we cannot use
	// the basic_auth directive as it will return 401 as expected
	// in a normal authentication request.
	//
	// So a username – password map will be used for authentication
	// and when left empty, all requests will be allowed.
	//
	// At this moment the passwords are stored in plain text. Since
	// the dns provider API tokens and keys are also plain text,
	// there’s currently no real benefit for adding additional
	// hashing or encryption mechanisms.
	Users map[string]string `json:"users"`

	providers []Provider
	logger    *zap.Logger
}

func init() {
	httpcaddyfile.RegisterDirective("ddns", parseCaddyfileDirective)
	httpcaddyfile.RegisterDirectiveOrder("ddns", "after", "route")
	caddy.RegisterModule(Handler{})
}

func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.ddns",
		New: func() caddy.Module { return new(Handler) },
	}
}

func (h *Handler) Provision(ctx caddy.Context) error {

	if nil == h.providers {
		h.providers = make([]Provider, 0)
	}

	if len(h.ProvidersRaw) > 0 {
		if err := h.provisionProvidersDirective(ctx); err != nil {
			return err
		}
	}

	if err := h.provisionProvidersFromApp(ctx); err != nil {
		return err
	}

	if 0 == len(h.providers) {
		return fmt.Errorf("no DNS providers defined")
	}

	h.logger = ctx.Logger()

	return nil
}

func (h *Handler) getTLSApp(ctx caddy.Context) (*caddytls.TLS, error) {
	app, err := ctx.AppIfConfigured("tls")

	if err != nil {
		return nil, err
	}

	if app == nil {
		return nil, nil
	}

	if x, ok := app.(*caddytls.TLS); ok {
		return x, nil
	}

	return nil, fmt.Errorf("tls app has unexpected type %T", app)
}

func (h *Handler) getDefaultBaseProvider(app *caddytls.TLS) BaseProvider {

	var (
		value = reflect.ValueOf(app).Elem()
		field = value.FieldByName("dns")
	)

	if field.IsValid() && !field.IsNil() {

		var provider = reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Interface()

		if object, ok := provider.(BaseProvider); ok {
			return object
		}
	}

	return nil
}

func (h *Handler) provisionProvidersFromApp(ctx caddy.Context) error {

	app, err := h.getTLSApp(ctx)

	if err != nil || app == nil {
		return err
	}

	var (
		handled  = make(map[any]bool)
		wrapped  = make(map[any]*StaticZonesProvider)
		zones    = make(map[any]map[string]bool)
		register = func(base BaseProvider, subjects []string) {

			if base == nil {
				return
			}

			// Provider already implements full Provider (including libdns.ZoneLister)
			if full, ok := base.(Provider); ok {

				if _, exists := handled[full]; !exists {
					h.providers, handled[full] = append(h.providers, full), true
				}

				return
			}

			if len(subjects) == 0 {
				return
			}

			// BaseProvider lacks ZoneLister -> wrap in StaticZonesProvider and accumulate zones
			wrapper, exists := wrapped[base]

			if !exists {

				wrapper = &StaticZonesProvider{
					provider: base,
					zones:    make([]libdns.Zone, 0),
				}

				wrapped[base], zones[base], h.providers = wrapper, make(map[string]bool), append(h.providers, wrapper)
			}

			for _, subj := range subjects {

				name := strings.ToLower(strings.TrimPrefix(subj, "*."))

				if name != "" && !zones[base][name] {
					wrapper.zones, zones[base][name] = append(wrapper.zones, libdns.Zone{Name: name}), true
				}
			}
		}
	)

	for _, existing := range h.providers {
		handled[existing] = true

		if x, ok := existing.(*StaticZonesProvider); ok {

			wrapped[x.provider], zones[x.provider] = x, make(map[string]bool)

			for _, z := range x.zones {
				zones[x.provider][strings.ToLower(z.Name)] = true
			}
		}
	}

	var (
		defaultProvider = h.getDefaultBaseProvider(app)
		defaultSubjects = make([]string, 0)
	)

	if app.Automation != nil {
		for _, policy := range app.Automation.Policies {

			var (
				subjects   = policy.Subjects()
				registered = false
			)

			for _, issuer := range policy.Issuers {
				acme, ok := issuer.(*caddytls.ACMEIssuer)

				if !ok || acme.Challenges == nil || acme.Challenges.DNS == nil {
					continue
				}

				var (
					config = reflect.ValueOf(acme.Challenges.DNS).Elem()
					field  = config.FieldByName("solver")
				)

				if !field.IsValid() || field.IsNil() {
					continue
				}

				solver, ok := reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Interface().(*certmagic.DNS01Solver)

				if !ok || solver.DNSProvider == nil {
					continue
				}

				if base, ok := solver.DNSProvider.(BaseProvider); ok {
					registered = true
					register(base, subjects)
				}
			}

			// If this policy relies on the global `tls.dns` provider, collect its subjects for globalBase
			if false == registered && defaultProvider != nil {
				defaultSubjects = append(defaultSubjects, subjects...)
			}
		}
	}

	if defaultProvider != nil {
		register(defaultProvider, defaultSubjects)
	}

	return nil
}

func (h *Handler) provisionProvidersDirective(ctx caddy.Context) error {

	val, err := ctx.LoadModule(h, "ProvidersRaw")

	if err != nil {
		return fmt.Errorf("loading DNS providers module: %v", err)
	}

	var interfaces = []reflect.Type{
		reflect.TypeOf((*libdns.RecordAppender)(nil)).Elem(),
		reflect.TypeOf((*libdns.RecordGetter)(nil)).Elem(),
		reflect.TypeOf((*libdns.RecordSetter)(nil)).Elem(),
		reflect.TypeOf((*libdns.RecordDeleter)(nil)).Elem(),
		reflect.TypeOf((*libdns.ZoneLister)(nil)).Elem(),
	}

	for i, c := 0, len(val.([]interface{})); i < c; i++ {

		var value = reflect.ValueOf(val.([]interface{})[i])
		var missing = make([]string, 0)
		var zoneHint = false

		if value.CanAddr() {
			value = value.Elem()
		}

		for _, expecting := range interfaces {

			if false == value.Type().Implements(expecting) {
				missing = append(missing, expecting.Name())

				if "ZoneLister" == expecting.Name() {
					zoneHint = true
				}
			}
		}

		if len(missing) > 0 {

			var err = fmt.Sprintf("DNS provider %s should implement ", ProviderName(value.Interface().(caddy.Module)))

			if len(missing) == 1 {
				err += "libdns." + missing[0]
			} else {
				err += "libdns.{" + strings.Join(missing, ", ") + "}"
			}

			if zoneHint {
				err += " (use provider ddns.static_zones to manually define zones)"
			}

			return errors.New(err)

		}

		h.providers = append(h.providers, value.Interface().(Provider))
	}

	return nil
}

func parseCaddyfileDirective(h httpcaddyfile.Helper) ([]httpcaddyfile.ConfigValue, error) {
	matcherSet, ok, err := h.MatcherToken()

	if err != nil {
		return nil, err
	}

	var handler = new(Handler)

	if err := handler.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}

	if !ok {
		matcherSet = caddy.ModuleMap{
			"path": h.JSON(caddyhttp.MatchPath{"/nic/update"}),
		}
	}

	return h.NewRoute(matcherSet, handler), nil
}

// UnmarshalCaddyfile sets up the handler from Caddyfile tokens. Syntax:
//
//	ddns {
//	    provider 	{
//	    	<name> ...
//		}
//		no_local_ip
//		users {
//			username password
//		}
//		trusted_remotes <ip prefix>...
//	}
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {

	if !d.Next() {
		return d.ArgErr()
	}

	for d.NextBlock(0) {
		switch d.Val() {
		case "providers":

			h.ProvidersRaw = make([]json.RawMessage, 0)

			for nesting := d.Nesting(); d.NextBlock(nesting); {

				var name = d.Val()

				encoder, err := caddyfile.UnmarshalModule(d, "dns.providers."+name)

				if err != nil {
					return err
				}

				h.ProvidersRaw = append(h.ProvidersRaw, caddyconfig.JSONModuleObject(encoder, "name", name, nil))
			}
		case "no_local_ip":
			h.NoLocalIp = true
		case "trusted_remotes":
			var args = d.RemainingArgs()
			if len(args) == 0 {
				return d.Errf("must specify at least one trusted remote")
			}
			h.TrustedRemotes = new(IPPrefixList)
			for i, c := 0, len(args); i < c; i++ {
				prefix, err := netip.ParsePrefix(args[i])

				if err != nil {
					return err
				}

				*h.TrustedRemotes = append(*h.TrustedRemotes, prefix)
			}
		case "users":
			h.Users = make(map[string]string)
			for nesting := d.Nesting(); d.NextBlock(nesting); {
				var name = d.Val()
				var passwd string
				d.Args(&passwd)
				if d.NextArg() {
					return d.ArgErr()
				}
				if _, x := h.Users[name]; x {
					return d.Errf("duplicate user %s", name)
				}
				h.Users[name] = passwd
			}
		default:
			return d.Errf("unrecognized subdirective '%s'", d.Val())
		}

	}

	return nil
}

func ProviderName(module caddy.Module) string {
	var name = module.CaddyModule().ID.Name()

	if v, ok := module.(*StaticZonesProvider); ok {
		if inner, ok := v.provider.(caddy.Module); ok {
			name += "(" + inner.CaddyModule().ID.Name() + ")"
		}
	}

	return module.CaddyModule().ID.Namespace() + "." + name
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
