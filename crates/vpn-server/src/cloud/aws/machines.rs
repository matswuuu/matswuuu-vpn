//! The instance types a region offers, and what they cost: EC2's `DescribeInstanceTypes`, and
//! the on-demand Linux prices from the [Price List Query API], which takes the
//! `pricing:GetProducts` permission. Without it the types come without prices.
//!
//! [Price List Query API]: https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/using-price-list-query-api.html

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;
use vpn_i18n::tr;

use super::super::cache::Cache;
use super::super::sort_machine_types;
use super::client::{Aws, Params};
use super::error::{AwsError, AwsResult};
use super::xml::Element;
use crate::api::{MachineType, Price};

/// Prices change rarely; the types a region offers a little more often.
static PRICES: Cache<Prices> = Cache::new(Duration::from_secs(24 * 60 * 60));
static TYPES: Cache<Vec<MachineType>> = Cache::new(Duration::from_secs(60 * 60));

/// How long listing the types waits for the prices before going without them.
const PRICE_WAIT: Duration = Duration::from_secs(10);

/// By region, held while its prices are being fetched.
static FETCHING: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>> =
    Mutex::new(BTreeMap::new());

/// At most this many pages of either list (100 each; a region has about a thousand types).
const PAGES: usize = 50;

/// A page of `GetProducts`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ProductsPage {
    /// Each product is a JSON document of its own.
    #[serde(default)]
    price_list: Vec<String>,
    next_token: Option<String>,
}

/// A product of the price list: what it is, and its prices.
#[derive(Debug, Deserialize)]
struct Product {
    product: ProductInfo,
    #[serde(default)]
    terms: Terms,
}

#[derive(Debug, Deserialize)]
struct ProductInfo {
    #[serde(default)]
    attributes: Attributes,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Attributes {
    instance_type: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct Terms {
    /// By offer term code.
    #[serde(rename = "OnDemand", default)]
    on_demand: BTreeMap<String, Term>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Term {
    /// By rate code.
    #[serde(default)]
    price_dimensions: BTreeMap<String, Dimension>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Dimension {
    unit: String,
    /// By currency: `{"USD": "0.0104000000"}`.
    price_per_unit: BTreeMap<String, String>,
}

/// A region's on-demand Linux prices per hour, by instance type.
#[derive(Debug, Default)]
struct Prices {
    currency: String,
    by_type: BTreeMap<String, f64>,
}

impl Prices {
    /// Take in one product of the price list (a JSON document of its own): its hourly price,
    /// if it is an instance type's.
    fn add(&mut self, product: &str) -> serde_json::Result<()> {
        let product: Product = serde_json::from_str(product)?;
        let Some(instance_type) = product.product.attributes.instance_type else {
            return Ok(());
        };
        let prices = product
            .terms
            .on_demand
            .values()
            .flat_map(|term| term.price_dimensions.values())
            .filter(|d| d.unit == "Hrs")
            .flat_map(|d| d.price_per_unit.iter())
            // No instance type is free by the hour: a zero is some other product. A price that
            // isn't a number is no price at all.
            .filter_map(|(currency, price)| Some((currency, price.parse::<f64>().ok()?)))
            .filter(|(_, price)| price.is_finite() && *price > 0.0);
        for (currency, price) in prices {
            currency.clone_into(&mut self.currency);
            self.by_type
                .entry(instance_type.clone())
                .and_modify(|p| *p = p.min(price))
                .or_insert(price);
        }
        Ok(())
    }

    fn of(&self, instance_type: &str) -> Option<Price> {
        self.by_type.get(instance_type).map(|&hour| Price {
            currency: self.currency.clone(),
            hour,
            ocpu_hour: 0.0,
            gb_hour: 0.0,
        })
    }
}

/// An item of `DescribeInstanceTypes`' `instanceTypeSet` as a machine type, without its price.
pub(super) fn machine_type(item: &Element) -> Option<MachineType> {
    let name = item.text_at("instanceType")?.to_string();
    let number = |path: &str| item.text_at(path).and_then(|n| n.parse::<f64>().ok());
    let archs: Vec<&str> = item
        .items("processorInfo/supportedArchitectures")
        .map(|a| a.text.trim())
        .collect();
    let arch = if archs.contains(&"x86_64") {
        "x86_64"
    } else if archs.contains(&"arm64") {
        "arm64"
    } else {
        return None;
    };
    let processor = match (
        item.text_at("processorInfo/manufacturer"),
        number("processorInfo/sustainedClockSpeedInGhz"),
    ) {
        (Some(maker), Some(ghz)) => Some(format!("{maker}, {ghz} GHz")),
        (Some(maker), None) => Some(maker.to_string()),
        (None, Some(ghz)) => Some(format!("{ghz} GHz")),
        (None, None) => None,
    };
    Some(MachineType {
        name,
        cpus: number("vCpuInfo/defaultVCpus").unwrap_or(0.0),
        memory_gb: number("memoryInfo/sizeInMiB").unwrap_or(0.0) / 1024.0,
        arch: Some(arch.to_string()),
        processor,
        network: item
            .text_at("networkInfo/networkPerformance")
            .map(str::to_string),
        free: item.text_at("freeTierEligible") == Some("true"),
        flex: None,
        price: None,
    })
}

// korsai-ignore[impl-away-from-type]: `machines` adds listing and pricing instance types to `Aws`, as `instance` and `network` add their operations, keeping `client` to signing and sending requests
impl Aws {
    /// The instance types the region offers on demand that Ubuntu runs on (HVM, on x86_64 or
    /// arm64: not Macs, which take dedicated hosts).
    async fn fetch_types(&self) -> AwsResult<Vec<MachineType>> {
        let mut types = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..PAGES {
            let mut params = Params::default();
            params
                .set("MaxResults", 100)
                .filter(1, "supported-usage-class", "on-demand")
                .filter(2, "supported-virtualization-type", "hvm")
                .filter_any(
                    3,
                    "processor-info.supported-architecture",
                    &["x86_64", "arm64"],
                );
            if let Some(t) = &token {
                params.set("NextToken", t);
            }
            let page = self.call("DescribeInstanceTypes", &params).await?;
            types.extend(page.items("instanceTypeSet").filter_map(machine_type));
            token = page.text_at("nextToken").map(str::to_string);
            if token.is_none() {
                break;
            }
        }
        Ok(types)
    }

    /// The region's on-demand Linux prices (shared tenancy, no preinstalled software).
    async fn fetch_prices(&self) -> AwsResult<Prices> {
        let filter = |field: &str, value: &str| json!({ "Type": "TERM_MATCH", "Field": field, "Value": value });
        let mut request = json!({
            "ServiceCode": "AmazonEC2",
            "FormatVersion": "aws_v1",
            "MaxResults": 100,
            "Filters": [
                filter("regionCode", &self.config.region),
                filter("operatingSystem", "Linux"),
                filter("operation", "RunInstances"),
                filter("tenancy", "Shared"),
                filter("preInstalledSw", "NA"),
                filter("capacitystatus", "Used"),
            ],
        });
        let odd = |e: serde_json::Error| AwsError::local(tr!("AWS sent something odd: {}", e));
        let mut prices = Prices::default();
        for _ in 0..PAGES {
            let page: ProductsPage =
                serde_json::from_value(self.pricing("GetProducts", &request).await?)
                    .map_err(odd)?;
            for product in &page.price_list {
                prices.add(product).map_err(odd)?;
            }
            match page.next_token.filter(|t| !t.is_empty()) {
                Some(next) => request["NextToken"] = json!(next),
                None => break,
            }
        }
        Ok(prices)
    }

    /// The region's prices if they come within [`PRICE_WAIT`]. The price list is long (a page
    /// at a time, every product with all its terms), so it is fetched in the background, once
    /// per region at a time, and kept: what isn't there in time is there on the next listing.
    async fn prices_in_time(&self) -> Option<Arc<Prices>> {
        let region = &self.config.region;
        if let Some(prices) = PRICES.fresh(region) {
            return Some(prices);
        }
        let lock = {
            let mut fetching = FETCHING.lock().ok()?;
            fetching.entry(region.clone()).or_default().clone()
        };
        // Whoever takes the lock first fetches, holding it until the prices are kept; the
        // others wait on it.
        if let Ok(guard) = lock.clone().try_lock_owned() {
            let aws = Self::new(self.config.clone());
            tokio::spawn(async move {
                let _guard = guard;
                if let Err(e) = PRICES.get(&aws.config.region, || aws.fetch_prices()).await {
                    eprintln!("vpn-server: AWS prices in {}: {e}", aws.config.region);
                }
            });
        }
        tokio::time::timeout(PRICE_WAIT, async {
            let _guard = lock.lock().await;
            PRICES.fresh(region)
        })
        .await
        .ok()
        .flatten()
    }

    /// The region's instance types, with prices if the account may read them (and they come
    /// in time).
    pub(super) async fn machine_types_inner(&self) -> AwsResult<Vec<MachineType>> {
        let key = format!("{}|{}", self.config.access_key_id, self.config.region);
        let (types, prices) = tokio::join!(
            TYPES.get(&key, || self.fetch_types()),
            self.prices_in_time(),
        );
        let mut types: Vec<MachineType> = types?
            .iter()
            .map(|t| MachineType {
                price: prices.as_ref().and_then(|p| p.of(&t.name)),
                ..t.clone()
            })
            .collect();
        sort_machine_types(&mut types);
        Ok(types)
    }
}

#[cfg(test)]
mod tests {
    use super::super::xml;
    use super::*;

    #[test]
    fn instance_types_from_ec2() {
        let page = xml::parse(
            r#"<DescribeInstanceTypesResponse><instanceTypeSet>
            <item>
                <instanceType>t4g.nano</instanceType><freeTierEligible>false</freeTierEligible>
                <processorInfo><supportedArchitectures><item>arm64</item></supportedArchitectures>
                    <sustainedClockSpeedInGhz>2.5</sustainedClockSpeedInGhz><manufacturer>AWS</manufacturer></processorInfo>
                <vCpuInfo><defaultVCpus>2</defaultVCpus></vCpuInfo>
                <memoryInfo><sizeInMiB>512</sizeInMiB></memoryInfo>
                <networkInfo><networkPerformance>Up to 5 Gigabit</networkPerformance></networkInfo>
            </item>
            <item>
                <instanceType>t3.micro</instanceType><freeTierEligible>true</freeTierEligible>
                <processorInfo><supportedArchitectures><item>x86_64</item></supportedArchitectures></processorInfo>
                <vCpuInfo><defaultVCpus>2</defaultVCpus></vCpuInfo>
                <memoryInfo><sizeInMiB>1024</sizeInMiB></memoryInfo>
            </item>
            <item><instanceType>mac1.metal</instanceType>
                <processorInfo><supportedArchitectures><item>x86_64_mac</item></supportedArchitectures></processorInfo>
            </item>
            </instanceTypeSet></DescribeInstanceTypesResponse>"#,
        )
        .unwrap();
        let types: Vec<MachineType> = page
            .items("instanceTypeSet")
            .filter_map(machine_type)
            .collect();
        let [nano, micro] = &types[..] else {
            panic!("two types: {types:?}")
        };
        assert_eq!((nano.cpus, nano.memory_gb), (2.0, 0.5));
        assert_eq!(nano.arch.as_deref(), Some("arm64"));
        assert_eq!(nano.processor.as_deref(), Some("AWS, 2.5 GHz"));
        assert_eq!(nano.network.as_deref(), Some("Up to 5 Gigabit"));
        assert!(!nano.free && micro.free);
        assert_eq!(
            (micro.arch.as_deref(), micro.processor.as_deref()),
            (Some("x86_64"), None)
        );
    }

    #[test]
    fn prices_from_the_price_list() {
        let product = |instance_type: &str, price: &str| {
            json!({
                "product": { "attributes": { "instanceType": instance_type } },
                "terms": {
                    "OnDemand": { "SKU.JRTCKXETXF": { "priceDimensions": {
                        "SKU.JRTCKXETXF.6YS6EN2CT7": { "unit": "Hrs", "pricePerUnit": { "USD": price } },
                    } } },
                    "Reserved": { "SKU.X": { "priceDimensions": {
                        "SKU.X.Y": { "unit": "Quantity", "pricePerUnit": { "USD": "100" } },
                    } } },
                },
            })
            .to_string()
        };
        let mut prices = Prices::default();
        prices.add(&product("t3.micro", "0.0120000000")).unwrap();
        prices.add(&product("t3.micro", "0.0000000000")).unwrap();
        prices.add(&product("t4g.nano", "0.0042000000")).unwrap();
        // Not an instance type: nothing to take in.
        prices.add(r#"{"product":{"attributes":{}}}"#).unwrap();
        assert!(prices.add("not json").is_err());
        assert_eq!(prices.of("t3.micro").unwrap().hour, 0.012);
        let nano = prices.of("t4g.nano").unwrap();
        assert_eq!((nano.currency.as_str(), nano.hour), ("USD", 0.0042));
        assert_eq!(prices.of("c7i.large"), None);
    }
}
