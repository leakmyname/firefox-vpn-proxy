package vpnclient

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// ProxyEndpoint is a selectable upstream CONNECT proxy.
type ProxyEndpoint struct {
	HostPort    string
	Country     string
	CountryCode string
	City        string
	Latency     time.Duration
}

// FilterCountries keeps countries matching code or name substring (case-insensitive).
// Examples: "us", "United States", "de", "Germany", "sg".
func FilterCountries(countries []Country, query string) []Country {
	query = strings.TrimSpace(strings.ToLower(query))
	if query == "" {
		return countries
	}
	var out []Country
	for _, c := range countries {
		code := strings.ToLower(c.Code)
		name := strings.ToLower(c.Name)
		if code == query || name == query || strings.Contains(name, query) || strings.Contains(code, query) {
			out = append(out, c)
			continue
		}
		// also match city names/codes
		var cities []City
		for _, city := range c.Cities {
			if strings.ToLower(city.Code) == query || strings.Contains(strings.ToLower(city.Name), query) {
				cities = append(cities, city)
			}
		}
		if len(cities) > 0 {
			cc := c
			cc.Cities = cities
			out = append(out, cc)
		}
	}
	return out
}

// ListEndpoints flattens server list into endpoints.
func ListEndpoints(countries []Country) []ProxyEndpoint {
	var out []ProxyEndpoint
	for _, c := range countries {
		for _, city := range c.Cities {
			for _, srv := range city.Servers {
				if srv.Hostname == "" || srv.Port <= 0 {
					continue
				}
				out = append(out, ProxyEndpoint{
					HostPort:    fmt.Sprintf("%s:%d", srv.Hostname, srv.Port),
					Country:     c.Name,
					CountryCode: c.Code,
					City:        city.Name,
				})
			}
		}
	}
	return out
}

// ListAvailableEndpoints returns non-quarantined CONNECT endpoints from
// locations available to the current account. Locked locations require a paid
// subscription and are excluded.
func ListAvailableEndpoints(countries []Country) []ProxyEndpoint {
	var out []ProxyEndpoint
	for _, c := range countries {
		if c.Locked {
			continue
		}
		for _, city := range c.Cities {
			for _, srv := range city.Servers {
				if srv.Quarantined {
					continue
				}
				host, port, ok := connectTarget(srv)
				if !ok {
					continue
				}
				out = append(out, ProxyEndpoint{
					HostPort:    fmt.Sprintf("%s:%d", host, port),
					Country:     c.Name,
					CountryCode: c.Code,
					City:        city.Name,
				})
			}
		}
	}
	return out
}

func connectTarget(srv Server) (string, int, bool) {
	if len(srv.Protocols) == 0 {
		return srv.Hostname, srv.Port, srv.Hostname != "" && srv.Port > 0
	}
	for _, protocol := range srv.Protocols {
		if protocol.Name != "connect" {
			continue
		}
		host := protocol.Host
		if host == "" {
			host = srv.Hostname
		}
		port := protocol.Port
		if port == 0 {
			port = srv.Port
		}
		if host != "" && port > 0 {
			return host, port, true
		}
	}
	return "", 0, false
}

// ProbeLatency TCP-dials each endpoint and records RTT. Failed endpoints get Latency < 0.
func ProbeLatency(endpoints []ProxyEndpoint, timeout time.Duration, concurrency int) []ProxyEndpoint {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if concurrency <= 0 {
		concurrency = 20
	}
	out := make([]ProxyEndpoint, len(endpoints))
	copy(out, endpoints)

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i := range out {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			start := time.Now()
			conn, err := net.DialTimeout("tcp", out[i].HostPort, timeout)
			if err != nil {
				out[i].Latency = -1
				return
			}
			_ = conn.Close()
			out[i].Latency = time.Since(start)
		}(i)
	}
	wg.Wait()
	return out
}

// PickFastest returns the lowest positive-latency endpoint.
func PickFastest(endpoints []ProxyEndpoint) (ProxyEndpoint, error) {
	var best ProxyEndpoint
	found := false
	for _, e := range endpoints {
		if e.Latency < 0 {
			continue
		}
		if !found || e.Latency < best.Latency {
			best = e
			found = true
		}
	}
	if !found {
		return ProxyEndpoint{}, fmt.Errorf("no reachable proxy endpoints")
	}
	return best, nil
}

// SortByLatency sorts reachable endpoints ascending; unreachable go last.
func SortByLatency(endpoints []ProxyEndpoint) []ProxyEndpoint {
	out := append([]ProxyEndpoint(nil), endpoints...)
	sort.SliceStable(out, func(i, j int) bool {
		li, lj := out[i].Latency, out[j].Latency
		if li < 0 && lj < 0 {
			return out[i].HostPort < out[j].HostPort
		}
		if li < 0 {
			return false
		}
		if lj < 0 {
			return true
		}
		if li == lj {
			return out[i].HostPort < out[j].HostPort
		}
		return li < lj
	})
	return out
}

// CountrySummary returns unique country code/name pairs for listing.
func CountrySummary(countries []Country) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, c := range countries {
		key := strings.ToUpper(c.Code) + "|" + c.Name
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		n := 0
		for _, city := range c.Cities {
			n += len(city.Servers)
		}
		out = append(out, fmt.Sprintf("%s\t%s\t%d servers", strings.ToUpper(c.Code), c.Name, n))
	}
	sort.Strings(out)
	return out
}
