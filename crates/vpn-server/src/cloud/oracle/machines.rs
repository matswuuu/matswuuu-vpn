//! The shapes an account can launch, and what they cost.
//!
//! The shapes are the compartment's ([`ListShapes`]). Their prices come from two public lists
//! that need no account: Oracle's [price list] has each part's price per unit, and the shape
//! list of Oracle's [cost estimator] which parts (OCPUs, memory, GPUs, local NVMe) each shape
//! is billed by. A shape that isn't on both has no price.
//!
//! [`ListShapes`]: https://docs.oracle.com/en-us/iaas/api/#/en/iaas/20160918/Shape/ListShapes
//! [price list]: https://www.oracle.com/cloud/price-list/
//! [cost estimator]: https://www.oracle.com/cloud/costestimator.html

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use hyper::Method;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use vpn_i18n::tr;

use super::super::cache::Cache;
use super::super::https::{self, query};
use super::super::sort_machine_types;
use super::client::Oracle;
use super::error::{OciError, OciResult};
use super::CORE;
use crate::api::{FlexRange, MachineType, Price};

const CURRENCY: &str = "USD";
const PRICE_LIST_HOST: &str = "apexapps.oracle.com";
const PRICE_LIST_PATH: &str = "/pls/apex/cetools/api/v1/products/?currencyCode=USD";
const ESTIMATOR_HOST: &str = "www.oracle.com";
const ESTIMATOR_SHAPES_PATH: &str = "/a/ocom/docs/cloudestimator2/data/shapes.json";

/// Prices change rarely; shapes more often (new ones, limits), and per compartment.
static PRICES: Cache<ShapePrices> = Cache::new(Duration::from_secs(24 * 60 * 60));
static SHAPES: Cache<Vec<Shape>> = Cache::new(Duration::from_secs(60 * 60));

/// A shape as `ListShapes` has it (the fields used here).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Shape {
    shape: String,
    /// `ALWAYS_FREE`, `LIMITED_FREE` or `PAID`.
    billing_type: Option<String>,
    #[serde(default)]
    is_flexible: bool,
    ocpus: Option<f64>,
    #[serde(rename = "memoryInGBs")]
    memory_gb: Option<f64>,
    gpus: Option<f64>,
    #[serde(rename = "localDisksTotalSizeInGBs")]
    local_disks_gb: Option<f64>,
    processor_description: Option<String>,
    networking_bandwidth_in_gbps: Option<f64>,
    ocpu_options: Option<OcpuOptions>,
    memory_options: Option<MemoryOptions>,
}

#[derive(Debug, Deserialize)]
struct OcpuOptions {
    min: Option<f64>,
    max: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct MemoryOptions {
    #[serde(rename = "minInGBs")]
    min_gb: Option<f64>,
    #[serde(rename = "maxInGBs")]
    max_gb: Option<f64>,
    #[serde(rename = "minPerOcpuInGBs")]
    min_per_ocpu_gb: Option<f64>,
    #[serde(rename = "maxPerOcpuInGBs")]
    max_per_ocpu_gb: Option<f64>,
}

/// Oracle's price list: a price per unit of each part.
#[derive(Debug, Deserialize)]
struct PriceList {
    #[serde(default)]
    items: Vec<PricedPart>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PricedPart {
    part_number: String,
    /// What a unit is: `OCPU Per Hour`, `Gigabyte Per Hour`, ...
    metric_name: String,
    #[serde(default)]
    currency_code_localizations: Vec<Localization>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Localization {
    currency_code: String,
    #[serde(default)]
    prices: Vec<Tier>,
}

/// A price of a part; a part may have tiers, the first ones free up to an allowance.
#[derive(Debug, Deserialize)]
struct Tier {
    /// `PAY_AS_YOU_GO`, or a commitment.
    model: String,
    value: Option<f64>,
}

/// The cost estimator's shapes: which parts each is billed by.
#[derive(Debug, Deserialize)]
struct Estimator {
    #[serde(default)]
    items: Vec<EstimatedShape>,
}

#[derive(Debug, Deserialize)]
struct EstimatedShape {
    name: String,
    #[serde(default)]
    products: Vec<Part>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Part {
    part_number: String,
}

/// What a part of a shape is billed by, per hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    Ocpu,
    MemoryGb,
    Gpu,
    NvmeTb,
}

impl Unit {
    /// The unit of a price list `metricName`; `None` for one not billed per hour of a machine.
    fn of_metric(metric: &str) -> Option<Self> {
        match metric.trim().to_ascii_lowercase().as_str() {
            "ocpu per hour" => Some(Self::Ocpu),
            "gigabyte per hour" | "gigabytes per hour" => Some(Self::MemoryGb),
            "gpu per hour" => Some(Self::Gpu),
            "nvme terabyte per hour" => Some(Self::NvmeTb),
            _ => None,
        }
    }
}

/// Per shape, its parts: what each is billed by and its price per unit and hour. A shape with
/// a part of another kind of price is left out.
#[derive(Debug, Default)]
struct ShapePrices(BTreeMap<String, Vec<(Unit, f64)>>);

impl ShapePrices {
    /// From the price list and the estimator's shapes.
    fn parse(price_list: &PriceList, estimator: &Estimator) -> Self {
        let mut parts = BTreeMap::new();
        for item in &price_list.items {
            // Not billed per hour of a machine (storage per month, ...): no shape of these.
            let Some(unit) = Unit::of_metric(&item.metric_name) else {
                continue;
            };
            let price = item
                .currency_code_localizations
                .iter()
                .filter(|c| c.currency_code == CURRENCY)
                .flat_map(|c| &c.prices)
                .filter(|p| p.model == "PAY_AS_YOU_GO")
                .filter_map(|p| p.value)
                // Tiers: the first ones may be free up to an allowance (`free` says so); the
                // price is what is paid beyond it.
                .reduce(f64::max);
            if let Some(price) = price {
                parts.insert(item.part_number.as_str(), (unit, price));
            }
        }
        let mut shapes = BTreeMap::new();
        for shape in &estimator.items {
            // A part that isn't priced per hour leaves the shape without a price.
            let products: Option<Vec<(Unit, f64)>> = shape
                .products
                .iter()
                .map(|p| parts.get(p.part_number.as_str()).copied())
                .collect();
            if let Some(products) = products.filter(|p| !p.is_empty()) {
                shapes.insert(shape.name.clone(), products);
            }
        }
        Self(shapes)
    }

    /// The price of `shape`, if its parts are known: OCPUs and memory per unit for a flexible
    /// one, else all of it per hour.
    fn price(&self, shape: &Shape) -> Option<Price> {
        let parts = self.0.get(&shape.shape)?;
        let amount = |n: Option<f64>| n.unwrap_or(0.0);
        let mut price = Price {
            currency: CURRENCY.into(),
            hour: 0.0,
            ocpu_hour: 0.0,
            gb_hour: 0.0,
        };
        for &(unit, per_unit) in parts {
            match unit {
                Unit::Ocpu if shape.is_flexible => price.ocpu_hour += per_unit,
                Unit::MemoryGb if shape.is_flexible => price.gb_hour += per_unit,
                Unit::Ocpu => price.hour += per_unit * amount(shape.ocpus),
                Unit::MemoryGb => price.hour += per_unit * amount(shape.memory_gb),
                Unit::Gpu => price.hour += per_unit * amount(shape.gpus),
                Unit::NvmeTb => price.hour += per_unit * amount(shape.local_disks_gb) / 1000.0,
            }
        }
        Some(price)
    }
}

/// `shape` as a machine type, with its price.
fn machine_type(shape: &Shape, prices: Option<&ShapePrices>) -> MachineType {
    let num = |n: Option<f64>| n.filter(|n| n.is_finite() && *n >= 0.0);
    let billing = shape.billing_type.as_deref().unwrap_or_default();
    let flex = shape.is_flexible.then(|| flex_range(shape)).flatten();
    // A flexible shape starts at its smallest size: what it costs at least.
    let (cpus, memory_gb) = match &flex {
        Some(f) => (
            f64::from(f.min_ocpus),
            (f64::from(f.min_ocpus) * f.min_memory_per_ocpu_gb)
                .max(f64::from(f.min_memory_gb))
                .ceil(),
        ),
        None => (
            num(shape.ocpus).unwrap_or(0.0),
            num(shape.memory_gb).unwrap_or(0.0),
        ),
    };
    let price = match billing {
        "ALWAYS_FREE" => Some(Price {
            currency: CURRENCY.into(),
            hour: 0.0,
            ocpu_hour: 0.0,
            gb_hour: 0.0,
        }),
        _ => prices.and_then(|p| p.price(shape)),
    };
    MachineType {
        name: shape.shape.clone(),
        cpus,
        memory_gb,
        arch: None,
        processor: shape
            .processor_description
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(str::to_string),
        network: num(shape.networking_bandwidth_in_gbps).map(|g| tr!("{g} Gbps")),
        free: matches!(billing, "ALWAYS_FREE" | "LIMITED_FREE"),
        flex,
        price,
    }
}

/// What a flexible shape takes, from its OCPU and memory options.
fn flex_range(shape: &Shape) -> Option<FlexRange> {
    let (ocpus, memory) = (shape.ocpu_options.as_ref()?, shape.memory_options.as_ref()?);
    let whole = |n: Option<f64>| n.map(|n| n.max(1.0) as u32);
    let min_ocpus = whole(ocpus.min)?;
    let max_ocpus = whole(ocpus.max)?.max(min_ocpus);
    let min_memory_gb = whole(memory.min_gb)?;
    let max_memory_gb = whole(memory.max_gb)?.max(min_memory_gb);
    let per_ocpu = |n: Option<f64>| n.filter(|n| n.is_finite() && *n > 0.0);
    let min_memory_per_ocpu_gb = per_ocpu(memory.min_per_ocpu_gb).unwrap_or(1.0);
    Some(FlexRange {
        min_ocpus,
        max_ocpus,
        min_memory_gb,
        max_memory_gb,
        min_memory_per_ocpu_gb,
        max_memory_per_ocpu_gb: per_ocpu(memory.max_per_ocpu_gb)
            .unwrap_or(f64::from(max_memory_gb))
            .max(min_memory_per_ocpu_gb),
    })
}

/// GET a public JSON document from Oracle.
async fn public_json<T: DeserializeOwned>(host: &str, path: &str) -> Result<T, String> {
    let headers = [("accept", "application/json".to_string())];
    let response = https::send(Method::GET, host, path, &headers, Vec::new()).await?;
    if !response.success() {
        return Err(tr!("{host} answered {}", response.status));
    }
    serde_json::from_slice(&response.body).map_err(|e| tr!("Oracle Cloud sent something odd: {e}"))
}

async fn fetch_prices() -> Result<ShapePrices, String> {
    let (price_list, estimator) = tokio::try_join!(
        public_json(PRICE_LIST_HOST, PRICE_LIST_PATH),
        public_json(ESTIMATOR_HOST, ESTIMATOR_SHAPES_PATH),
    )?;
    Ok(ShapePrices::parse(&price_list, &estimator))
}

// korsai-ignore[impl-away-from-type]: `machines` adds listing and pricing shapes to `Oracle`, as `instance` and `network` add their operations, keeping `client` to signing and sending requests
impl Oracle {
    /// Every shape the compartment can launch, once each (the list repeats them per
    /// availability domain).
    async fn fetch_shapes(&self) -> OciResult<Vec<Shape>> {
        let mut shapes = Vec::new();
        let mut seen = BTreeSet::new();
        let mut page: Option<String> = None;
        for _ in 0..50 {
            let mut q = vec![("compartmentId", self.compartment()), ("limit", "100")];
            if let Some(ad) = &self.config.availability_domain {
                q.push(("availabilityDomain", ad));
            }
            if let Some(p) = &page {
                q.push(("page", p));
            }
            let path = format!("{CORE}/shapes?{}", query(&q));
            let response = self
                .raw(Method::GET, &self.core_host(), &path, None)
                .await?;
            let list: Vec<Shape> = serde_json::from_slice(&response.body)
                .map_err(|e| OciError::local(tr!("Oracle Cloud sent something odd: {e}")))?;
            for shape in list {
                if seen.insert(shape.shape.clone()) {
                    shapes.push(shape);
                }
            }
            page = response.header("opc-next-page").filter(|p| !p.is_empty());
            if page.is_none() {
                break;
            }
        }
        Ok(shapes)
    }

    /// The compartment's shapes as machine types, with prices if Oracle's price lists answer.
    pub(super) async fn machine_types_inner(&self) -> OciResult<Vec<MachineType>> {
        let key = format!(
            "{}|{}|{}",
            self.config.region,
            self.compartment(),
            self.config
                .availability_domain
                .as_deref()
                .unwrap_or_default()
        );
        let (shapes, prices) = tokio::join!(
            SHAPES.get(&key, || self.fetch_shapes()),
            PRICES.get(CURRENCY, fetch_prices),
        );
        let prices: Option<Arc<ShapePrices>> = prices
            .inspect_err(|e| eprintln!("vpn-server: Oracle Cloud prices: {e}"))
            .ok();
        let mut types: Vec<MachineType> = shapes?
            .iter()
            .map(|s| machine_type(s, prices.as_deref()))
            .collect();
        sort_machine_types(&mut types);
        Ok(types)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn parsed<T: DeserializeOwned>(v: Value) -> T {
        serde_json::from_value(v).unwrap()
    }

    fn prices() -> ShapePrices {
        let item = |number: &str, metric: &str, prices: Value| {
            json!({
                "partNumber": number, "metricName": metric,
                "currencyCodeLocalizations": [{ "currencyCode": "USD", "prices": prices }],
            })
        };
        let flat = |v: f64| json!([{ "model": "PAY_AS_YOU_GO", "value": v }]);
        let price_list = json!({ "items": [
            item("B93113", "OCPU Per Hour", flat(0.025)),
            item("B93114", "Gigabyte Per Hour", flat(0.0015)),
            item("B93297", "OCPU Per Hour", json!([
                { "model": "PAY_AS_YOU_GO", "value": 0, "rangeMin": 0, "rangeMax": 3000 },
                { "model": "PAY_AS_YOU_GO", "value": 0.01, "rangeMin": 3000 },
            ])),
            item("B93298", "Gigabyte Per Hour", flat(0.0015)),
            item("B88514", "OCPU Per Hour", flat(0.0638)),
            item("B95909", "GPU Per Hour", flat(2.0)),
            item("B1", "Gigabyte Storage Capacity Per Month", flat(0.0255)),
        ]});
        let shape = |name: &str, parts: &[&str]| json!({ "name": name, "products": parts.iter().map(|p| json!({ "partNumber": p })).collect::<Vec<_>>() });
        let estimator = json!({ "items": [
            shape("VM.Standard.E4.Flex", &["B93113", "B93114"]),
            shape("VM.Standard.A1.Flex", &["B93297", "B93298"]),
            shape("VM.Standard2.1", &["B88514"]),
            shape("VM.GPU.A10.1", &["B95909"]),
            // A part not billed per hour, or not on the price list: no price.
            shape("VM.Odd", &["B1"]),
            shape("VM.Gone", &["B0"]),
        ]});
        ShapePrices::parse(&parsed(price_list), &parsed(estimator))
    }

    fn flex(name: &str, billing: &str) -> Shape {
        parsed(json!({
            "shape": name, "isFlexible": true, "billingType": billing,
            "ocpus": 1.0, "memoryInGBs": 16.0, "processorDescription": " 2.55 GHz AMD EPYC 7J13 ",
            "networkingBandwidthInGbps": 1.0,
            "ocpuOptions": { "min": 1.0, "max": 64.0 },
            "memoryOptions": { "minInGBs": 1.0, "maxInGBs": 1024.0, "minPerOcpuInGBs": 1.0,
                               "maxPerOcpuInGBs": 64.0, "defaultPerOcpuInGBs": 16.0 },
        }))
    }

    #[test]
    fn shapes_become_priced_machine_types() {
        let prices = prices();
        let e4 = machine_type(&flex("VM.Standard.E4.Flex", "PAID"), Some(&prices));
        assert_eq!((e4.cpus, e4.memory_gb, e4.free), (1.0, 1.0, false));
        assert_eq!(e4.processor.as_deref(), Some("2.55 GHz AMD EPYC 7J13"));
        assert_eq!(e4.network.as_deref(), Some("1 Gbps"));
        let range = e4.flex.unwrap();
        assert_eq!(
            (range.min_ocpus, range.max_ocpus, range.max_memory_gb),
            (1, 64, 1024)
        );
        let price = e4.price.unwrap();
        assert_eq!(
            (price.hour, price.ocpu_hour, price.gb_hour),
            (0.0, 0.025, 0.0015)
        );
        assert!((price.hourly(2.0, 16.0) - 0.074).abs() < 1e-9);

        // Free up to an allowance: the price is what is paid beyond it.
        let a1 = machine_type(&flex("VM.Standard.A1.Flex", "LIMITED_FREE"), Some(&prices));
        assert!(a1.free);
        assert_eq!(a1.price.unwrap().ocpu_hour, 0.01);

        let micro = parsed(
            json!({ "shape": "VM.Standard.E2.1.Micro", "billingType": "ALWAYS_FREE",
                                   "ocpus": 1.0, "memoryInGBs": 1.0 }),
        );
        let micro = machine_type(&micro, None);
        assert!(micro.free && micro.flex.is_none());
        assert_eq!(micro.price.unwrap().hour, 0.0);

        let fixed = parsed(
            json!({ "shape": "VM.Standard2.1", "billingType": "PAID", "ocpus": 1.0, "memoryInGBs": 15.0 }),
        );
        let fixed = machine_type(&fixed, Some(&prices));
        assert_eq!((fixed.cpus, fixed.memory_gb), (1.0, 15.0));
        assert_eq!(fixed.price.unwrap().hour, 0.0638);
        let gpu = parsed(
            json!({ "shape": "VM.GPU.A10.1", "ocpus": 15.0, "memoryInGBs": 240.0, "gpus": 1 }),
        );
        assert_eq!(machine_type(&gpu, Some(&prices)).price.unwrap().hour, 2.0);

        for unknown in ["VM.Odd", "VM.Gone", "VM.Unlisted"] {
            let shape = parsed(json!({ "shape": unknown, "ocpus": 1.0, "memoryInGBs": 1.0 }));
            assert_eq!(machine_type(&shape, Some(&prices)).price, None, "{unknown}");
        }
    }

    #[test]
    fn units_of_metrics() {
        assert_eq!(Unit::of_metric("OCPU Per Hour"), Some(Unit::Ocpu));
        assert_eq!(Unit::of_metric("Gigabytes Per Hour"), Some(Unit::MemoryGb));
        assert_eq!(
            Unit::of_metric("NVMe Terabyte Per Hour"),
            Some(Unit::NvmeTb)
        );
        assert_eq!(Unit::of_metric("Node Per Hour"), None);
    }
}
