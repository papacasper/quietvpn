//! The country list: countries, and the servers of those opened.

use std::collections::HashSet;

use crate::api::ListedServer;

#[derive(Debug, Clone, Default)]
pub struct Country {
    pub name: String,
    pub code: String,
    /// Indices into the server list, in recommended order.
    pub servers: Vec<usize>,
}

/// Countries with servers, by name.
pub fn countries(servers: &[ListedServer]) -> Vec<Country> {
    let mut map = std::collections::BTreeMap::new();
    for (index, server) in servers.iter().enumerate() {
        let Some(place) = server.locations.first() else {
            continue;
        };
        map.entry((place.country.name.clone(), place.country.code.clone()))
            .or_insert_with(Vec::new)
            .push(index);
    }
    map.into_iter()
        .map(|((name, code), servers)| Country {
            name,
            code,
            servers,
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    /// Index into the countries.
    Country(usize),
    /// Index into the servers.
    Server(usize),
}

/// Matches country name or code, or a city, ignoring case.
pub fn rows(
    countries: &[Country],
    servers: &[ListedServer],
    query: &str,
    open: &HashSet<String>,
) -> Vec<Row> {
    let query = query.trim().to_lowercase();
    let mut rows = Vec::new();
    for (index, country) in countries.iter().enumerate() {
        let by_country = query.is_empty()
            || country.name.to_lowercase().contains(&query)
            || country.code.to_lowercase() == query;
        let in_city = |i: &usize| {
            servers[*i]
                .locations
                .first()
                .is_some_and(|p| p.country.city.name.to_lowercase().contains(&query))
        };
        if !by_country && !country.servers.iter().any(in_city) {
            continue;
        }
        rows.push(Row::Country(index));
        if open.contains(&country.code) {
            let shown = country.servers.iter().filter(|i| by_country || in_city(i));
            rows.extend(shown.map(|i| Row::Server(*i)));
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Place, PlaceCity, PlaceCountry};

    fn server(country: &str, code: &str, city: &str) -> ListedServer {
        ListedServer {
            locations: vec![Place {
                country: PlaceCountry {
                    name: country.into(),
                    code: code.into(),
                    city: PlaceCity {
                        id: 1,
                        name: city.into(),
                    },
                },
                ..Place::default()
            }],
            ..ListedServer::default()
        }
    }

    #[test]
    fn search_and_expand() {
        let servers = [
            server("Sweden", "SE", "Stockholm"),
            server("Norway", "NO", "Oslo"),
            server("Sweden", "SE", "Gothenburg"),
        ];
        let countries = countries(&servers);
        assert_eq!(countries[0].name, "Norway");
        let mut open = HashSet::new();
        let shown = |q: &str, open: &HashSet<String>| rows(&countries, &servers, q, open);
        assert_eq!(shown("", &open), [Row::Country(0), Row::Country(1)]);
        assert_eq!(shown("swe", &open), [Row::Country(1)]);
        open.insert("SE".to_string());
        assert_eq!(
            shown("se", &open),
            [Row::Country(1), Row::Server(0), Row::Server(2)]
        );
        assert_eq!(shown("gothen", &open), [Row::Country(1), Row::Server(2)]);
        assert!(shown("zzz", &open).is_empty());
    }
}
