package dyndns_handler

import (
	"iter"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"
	"go.uber.org/zap"
)

type Provider interface {
	BaseProvider
	libdns.ZoneLister
}

type BaseProvider interface {
	libdns.RecordSetter
	libdns.RecordDeleter
	libdns.RecordAppender
	libdns.RecordGetter
}

func GetGlobalProvider(tls *caddytls.TLS) BaseProvider {

	if nil == tls {
		return nil
	}

	if provider, ok := readUnexportedField[BaseProvider](tls, "dns"); ok {
		return provider
	}

	return nil
}

func GetProvidersFromAutomation(tls *caddytls.TLS) iter.Seq2[[]string, []BaseProvider] {

	return func(yield func([]string, []BaseProvider) bool) {

		if tls == nil || tls.Automation == nil {
			return
		}

		for _, policy := range tls.Automation.Policies {

			var (
				subjects  = policy.Subjects()
				providers []BaseProvider
			)

			for _, issuer := range policy.Issuers {
				acme, ok := issuer.(*caddytls.ACMEIssuer)

				if !ok || acme.Challenges == nil || acme.Challenges.DNS == nil {
					continue
				}

				solver, ok := readUnexportedField[*certmagic.DNS01Solver](acme.Challenges.DNS, "solver")

				if false == ok || nil == solver || nil == solver.DNSProvider {
					continue
				}

				if base, ok := solver.DNSProvider.(BaseProvider); ok {
					providers = append(providers, base)
				}
			}

			if false == yield(subjects, providers) {
				return
			}
		}
	}
}

type providerRegistry struct {
	logger    *zap.Logger
	providers *[]Provider
	handled   map[any]bool
	wrapped   map[any]*StaticZonesProvider
	zones     map[any]map[string]bool
}

func newProviderRegistry(logger *zap.Logger, dst *[]Provider) *providerRegistry {
	return &providerRegistry{
		logger:    logger,
		providers: dst,
		handled:   make(map[any]bool),
		wrapped:   make(map[any]*StaticZonesProvider),
		zones:     make(map[any]map[string]bool),
	}
}

func (r *providerRegistry) append(provider Provider) {
	*r.providers = append(*r.providers, provider)
}

func (r *providerRegistry) register(base BaseProvider, subjects []string) {

	if nil == base {
		return
	}

	// Provider already implements full Provider (including libdns.ZoneLister)
	if full, ok := base.(Provider); ok {

		if false == r.handled[full] {
			r.handled[full] = true
			r.append(full)
		}

		return
	}

	if 0 == len(subjects) {
		var name string

		if mod, ok := base.(caddy.Module); ok {
			name = ProviderName(mod)
		}

		r.logger.Warn(
			"skipping DNS provider from tls app because it does not implement libdns.ZoneLister and no TLS policy subjects were found; configure providers with ddns.static_zones explicitly",
			zap.String("provider", name),
		)

		return
	}

	// BaseProvider lacks ZoneLister -> wrap in StaticZonesProvider and accumulate zones
	var wrapper, exists = r.wrapped[base]

	if false == exists {

		wrapper = &StaticZonesProvider{
			provider: base,
			zones:    make([]libdns.Zone, 0, len(subjects)),
		}

		r.wrapped[base], r.zones[base] = wrapper, make(map[string]bool)
		r.append(wrapper)
	}

	var seen = r.zones[base]

	for _, subj := range subjects {

		name := strings.ToLower(strings.TrimPrefix(subj, "*."))

		if "" != name && false == seen[name] {
			seen[name] = true
			wrapper.zones = append(wrapper.zones, libdns.Zone{Name: name})
		}
	}
}
