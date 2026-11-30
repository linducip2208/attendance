use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoPoint {
    pub lat: f64,
    pub lon: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircleGeofence {
    pub center: GeoPoint,
    pub radius_m: f64,
}

pub fn haversine_m(a: &GeoPoint, b: &GeoPoint) -> f64 {
    let r = 6_371_000.0;
    let dlat = (b.lat - a.lat).to_radians();
    let dlon = (b.lon - a.lon).to_radians();
    let la1 = a.lat.to_radians();
    let la2 = b.lat.to_radians();
    let h = (dlat / 2.0).sin().powi(2) + la1.cos() * la2.cos() * (dlon / 2.0).sin().powi(2);
    2.0 * r * h.sqrt().asin()
}

pub fn point_in_polygon(p: &GeoPoint, poly: &[GeoPoint]) -> bool {
    let mut inside = false;
    let mut j = poly.len().saturating_sub(1);
    for i in 0..poly.len() {
        let xi = poly[i].lon;
        let yi = poly[i].lat;
        let xj = poly[j].lon;
        let yj = poly[j].lat;
        if ((yi > p.lat) != (yj > p.lat)) && (p.lon < (xj - xi) * (p.lat - yi) / (yj - yi) + xi) {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Impossible travel: distance / elapsed must be plausible (< 300 m/s ~ airliner+margin).
pub fn impossible_travel(a: &GeoPoint, b: &GeoPoint, elapsed_secs: f64) -> bool {
    if elapsed_secs <= 0.0 {
        return true;
    }
    haversine_m(a, b) / elapsed_secs > 300.0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocationVerdict {
    Pass,
    Warning,
    ReviewRequired,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocationEvidence {
    pub accuracy_m: f64,
    pub mock_indicator: bool,
    pub timestamp_skew_secs: f64,
}

pub fn classify_circle(
    dist_m: f64,
    radius_m: f64,
    ev: &LocationEvidence,
    accuracy_threshold_m: f64,
) -> LocationVerdict {
    if ev.mock_indicator {
        return LocationVerdict::Rejected;
    }
    if ev.timestamp_skew_secs.abs() > 300.0 {
        return LocationVerdict::ReviewRequired;
    }
    if ev.accuracy_m > accuracy_threshold_m {
        return LocationVerdict::ReviewRequired; // poor GPS != fraud; HR review
    }
    if dist_m <= radius_m {
        LocationVerdict::Pass
    } else if dist_m <= radius_m * 1.5 {
        LocationVerdict::Warning
    } else {
        LocationVerdict::ReviewRequired
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn haversine_jakarta_monumen() {
        let a = GeoPoint {
            lat: -6.1754,
            lon: 106.8272,
        };
        let b = GeoPoint {
            lat: -6.1754,
            lon: 106.8272,
        };
        assert!(haversine_m(&a, &b) < 1.0);
    }
    #[test]
    fn circle_check() {
        let c = GeoPoint {
            lat: -6.2,
            lon: 106.8,
        };
        let inside = GeoPoint {
            lat: -6.2005,
            lon: 106.8005,
        };
        assert!(haversine_m(&c, &inside) < 200.0);
    }
    #[test]
    fn mock_always_rejected() {
        let ev = LocationEvidence {
            accuracy_m: 5.0,
            mock_indicator: true,
            timestamp_skew_secs: 0.0,
        };
        assert_eq!(
            classify_circle(10.0, 100.0, &ev, 50.0),
            LocationVerdict::Rejected
        );
    }
    #[test]
    fn poor_accuracy_goes_to_review_not_reject() {
        let ev = LocationEvidence {
            accuracy_m: 500.0,
            mock_indicator: false,
            timestamp_skew_secs: 0.0,
        };
        assert_eq!(
            classify_circle(10.0, 100.0, &ev, 50.0),
            LocationVerdict::ReviewRequired
        );
    }
    #[test]
    fn impossible_travel_detected() {
        let a = GeoPoint {
            lat: -6.2,
            lon: 106.8,
        };
        let b = GeoPoint {
            lat: 35.68,
            lon: 139.69,
        }; // tokyo
        assert!(impossible_travel(&a, &b, 60.0));
        assert!(!impossible_travel(&a, &a, 60.0));
    }
    #[test]
    fn polygon_contains() {
        let poly = vec![
            GeoPoint { lat: 0.0, lon: 0.0 },
            GeoPoint { lat: 0.0, lon: 1.0 },
            GeoPoint { lat: 1.0, lon: 1.0 },
            GeoPoint { lat: 1.0, lon: 0.0 },
        ];
        assert!(point_in_polygon(&GeoPoint { lat: 0.5, lon: 0.5 }, &poly));
        assert!(!point_in_polygon(&GeoPoint { lat: 2.0, lon: 2.0 }, &poly));
    }
}
