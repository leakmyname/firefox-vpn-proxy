package vpnclient

import (
        "encoding/json"
        "fmt"
        "net/http"
)

const remoteSettingsURL = "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"

type Server struct {
        Hostname    string     `json:"hostname"`
        Port        int        `json:"port"`
        Quarantined bool       `json:"quarantined"`
        Protocols   []Protocol `json:"protocols"`
}

type Protocol struct {
        Name           string `json:"name"`
        Scheme         string `json:"scheme"`
        Host           string `json:"host"`
        Port           int    `json:"port"`
        TemplateString string `json:"templateString"`
}

type City struct {
        Name    string   `json:"name"`
        Code    string   `json:"code"`
        Servers []Server `json:"servers"`
}

type Country struct {
        Name   string `json:"name"`
        Code   string `json:"code"`
        Cities []City `json:"cities"`
        Locked bool   `json:"locked"`
}

type remoteSettingsResponse struct {
        Data []Country `json:"data"`
}

func FetchServerList() ([]Country, error) {
        req, err := http.NewRequest(http.MethodGet, remoteSettingsURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := HTTPClient().Do(req)
        if err != nil {
                return nil, err
        }
        defer resp.Body.Close()

        var rsResp remoteSettingsResponse
        if err := json.NewDecoder(resp.Body).Decode(&rsResp); err != nil {
                return nil, err
        }
        return deduplicateServers(rsResp.Data), nil
}

func deduplicateServers(countries []Country) []Country {
        seen := make(map[string]struct{})
        var result []Country

        for _, country := range countries {
                var cities []City
                for _, city := range country.Cities {
                        var servers []Server
                        for _, srv := range city.Servers {
                                key := fmt.Sprintf("%s:%d", srv.Hostname, srv.Port)
                                if _, exists := seen[key]; exists {
                                        continue
                                }
                                seen[key] = struct{}{}
                                servers = append(servers, srv)
                        }
                        if len(servers) > 0 {
                                city.Servers = servers
                                cities = append(cities, city)
                        }
                }
                if len(cities) > 0 {
                        country.Cities = cities
                        result = append(result, country)
                }
        }
        return result
}

func PrintServerList(countries []Country) {
        for _, c := range countries {
                for _, city := range c.Cities {
                        for _, srv := range city.Servers {
                                if srv.Hostname != "" && srv.Port > 0 {
                                        host := fmt.Sprintf("%s:%d", srv.Hostname, srv.Port)
                                        fmt.Printf("%s - %s / %s\n", host, c.Name, city.Name)
                                }
                        }
                }
        }
}

// ConnectProxyHosts returns host:port pairs suitable as CONNECT proxies.
func ConnectProxyHosts(countries []Country) []string {
        var result []string
        for _, country := range countries {
                for _, city := range country.Cities {
                        for _, srv := range city.Servers {
                                if srv.Hostname != "" && srv.Port > 0 {
                                        result = append(result, fmt.Sprintf("%s:%d", srv.Hostname, srv.Port))
                                }
                        }
                }
        }
        return result
}
