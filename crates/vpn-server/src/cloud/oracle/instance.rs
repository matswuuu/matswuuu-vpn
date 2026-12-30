use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hyper::Method;
use serde_json::{json, Value};
use vpn_i18n::tr;

use super::super::https::query;
use super::super::{CloudProvider, CreateRequest, InstanceState, Phase};
use super::client::{id_of, Oracle};
use super::error::{text, OciError, OciResult};
use super::network::nsg_rules;
use super::{CORE, DEFAULT_UBUNTU, TAG};
use crate::api::{FirewallRule, MachineType};
impl Oracle {
    async fn image(&self, shape: &str) -> OciResult<String> {
        if let Some(image) = &self.config.image {
            return Ok(image.clone());
        }
        let version = self
            .config
            .ubuntu_version
            .as_deref()
            .unwrap_or(DEFAULT_UBUNTU);
        let list = self
            .get(&format!(
                "/images?{}",
                query(&[
                    ("compartmentId", self.compartment()),
                    ("operatingSystem", "Canonical Ubuntu"),
                    ("operatingSystemVersion", version),
                    ("shape", shape),
                    ("lifecycleState", "AVAILABLE"),
                    ("sortBy", "TIMECREATED"),
                    ("sortOrder", "DESC"),
                    ("limit", "1"),
                ])
            ))
            .await?;
        list.as_array()
            .and_then(|l| l.first())
            .map(id_of)
            .transpose()?
            .ok_or_else(|| {
                OciError::local(tr!(
                    "no Canonical Ubuntu {version} image for {shape} in {}",
                    self.config.region
                ))
            })
    }

    async fn availability_domains(&self) -> OciResult<Vec<String>> {
        if let Some(ad) = &self.config.availability_domain {
            return Ok(vec![ad.clone()]);
        }
        let list = self
            .call(
                Method::GET,
                &self.identity_host(),
                &format!(
                    "{CORE}/availabilityDomains?{}",
                    query(&[("compartmentId", &self.config.tenancy)])
                ),
                None,
            )
            .await?;
        let names: Vec<String> = list.as_array().map_or_else(Vec::new, |l| {
            l.iter()
                .filter_map(|a| a["name"].as_str().map(str::to_string))
                .collect()
        });
        if names.is_empty() {
            return Err(OciError::local(tr!(
                "the region has no availability domains"
            )));
        }
        Ok(names)
    }
}

impl Oracle {
    async fn launch(
        &self,
        request: &CreateRequest<'_>,
        subnet: &str,
        nsg: &str,
    ) -> OciResult<String> {
        let shape = request.machine;
        let image = self.image(&shape.name).await?;
        let mut source = json!({ "sourceType": "image", "imageId": image });
        if let Some(gb) = self.config.boot_volume_gb {
            source["bootVolumeSizeInGBs"] = json!(gb);
        }
        let mut body = json!({
            "compartmentId": self.compartment(),
            "displayName": request.name,
            "shape": shape.name,
            "sourceDetails": source,
            "createVnicDetails": {
                "subnetId": subnet, "assignPublicIp": true, "nsgIds": [nsg],
                "displayName": request.name,
            },
            // Only the first-boot script: no keys for the image's default user.
            "metadata": { "user_data": STANDARD.encode(request.user_data) },
            "instanceOptions": { "areLegacyImdsEndpointsDisabled": true },
            "freeformTags": { TAG: request.id },
        });
        // A flexible shape's size ([`super::validate_machine`] checked it is given).
        if let (Some(ocpus), Some(memory)) = (shape.ocpus, shape.memory_gb) {
            body["shapeConfig"] = json!({ "ocpus": ocpus, "memoryInGBs": memory });
        }
        // Capacity differs between availability domains: try each until one takes it.
        let mut errors = Vec::new();
        for ad in self.availability_domains().await? {
            body["availabilityDomain"] = json!(ad);
            match self.post("/instances", &body).await {
                Ok(instance) => return id_of(&instance),
                Err(e) if matches!(e.status, 401 | 403) => return Err(e),
                Err(e) => errors.push(format!("{ad}: {e}")),
            }
        }
        Err(OciError::local(tr!(
            "no availability domain could launch {}: {}",
            shape.name,
            errors.join("; ")
        )))
    }

    async fn create_inner(&self, request: &CreateRequest<'_>) -> OciResult<Value> {
        let (subnet, vcn) = self.network().await?;
        let nsg = self
            .post(
                "/networkSecurityGroups",
                &json!({
                    "compartmentId": self.compartment(), "vcnId": vcn,
                    "displayName": format!("vpn-server-{}", request.name),
                    "freeformTags": { TAG: request.id },
                }),
            )
            .await?;
        let nsg = id_of(&nsg)?;
        let launched = async {
            self.wait_available(&format!("/networkSecurityGroups/{nsg}"))
                .await?;
            self.sync_nsg(&nsg, &nsg_rules(request.rules)).await?;
            self.launch(request, &subnet, &nsg).await
        }
        .await;
        match launched {
            Ok(instance) => Ok(json!({
                "compartment": self.compartment(), "instance": instance, "nsg": nsg,
            })),
            Err(e) => {
                if let Err(cleanup) = self
                    .delete_path(&format!("/networkSecurityGroups/{nsg}"))
                    .await
                {
                    eprintln!("vpn-server: could not delete NSG {nsg} again: {cleanup}");
                }
                Err(e)
            }
        }
    }

    async fn console_inner(&self, instance: &str) -> OciResult<String> {
        let history = self
            .post(
                "/instanceConsoleHistories",
                &json!({ "instanceId": instance, "freeformTags": { TAG: "console" } }),
            )
            .await?;
        let id = id_of(&history)?;
        let read = async {
            for _ in 0..30 {
                let h = self.get(&format!("/instanceConsoleHistories/{id}")).await?;
                match h["lifecycleState"].as_str() {
                    Some("SUCCEEDED") => {
                        let data = self
                            .raw(
                                Method::GET,
                                &self.core_host(),
                                &format!(
                                    "{CORE}/instanceConsoleHistories/{id}/data?{}",
                                    // Console history keeps at most 1 MB; the first boot's
                                    // reports are near its start.
                                    query(&[("offset", "0"), ("length", "1048576")])
                                ),
                                None,
                            )
                            .await?;
                        // The content comes as text; older API versions sent a JSON string.
                        return Ok(serde_json::from_slice::<String>(&data.body)
                            // korsai-ignore[silent-error]: not a JSON string means the current API's plain text, which `text()` gives; nothing failed
                            .unwrap_or_else(|_| data.text()));
                    }
                    Some("FAILED") => {
                        return Err(OciError::local(tr!("capturing the console failed")))
                    }
                    _ => tokio::time::sleep(Duration::from_secs(2)).await,
                }
            }
            Err(OciError::local(tr!("capturing the console took too long")))
        }
        .await;
        if let Err(e) = self
            .delete_path(&format!("/instanceConsoleHistories/{id}"))
            .await
        {
            eprintln!("vpn-server: could not delete console history {id}: {e}");
        }
        read
    }

    async fn public_ip(&self, compartment: &str, instance: &str) -> OciResult<Option<String>> {
        let attachments = self
            .get(&format!(
                "/vnicAttachments?{}",
                query(&[("compartmentId", compartment), ("instanceId", instance)])
            ))
            .await?;
        let vnic = attachments.as_array().and_then(|l| {
            l.iter()
                .find(|a| a["lifecycleState"].as_str() == Some("ATTACHED"))
                .and_then(|a| a["vnicId"].as_str().map(str::to_string))
        });
        let Some(vnic) = vnic else {
            return Ok(None);
        };
        let vnic = self.get(&format!("/vnics/{vnic}")).await?;
        Ok(vnic["publicIp"].as_str().map(str::to_string))
    }
}

/// What the provider kept for a server.
struct Data {
    compartment: String,
    instance: Option<String>,
    nsg: Option<String>,
}

impl Data {
    fn of(v: &Value) -> Result<Self, String> {
        let s = |k: &str| v[k].as_str().map(str::to_string);
        Ok(Self {
            compartment: s("compartment")
                .ok_or_else(|| tr!("the server has no Oracle Cloud compartment"))?,
            instance: s("instance"),
            nsg: s("nsg"),
        })
    }
}

#[async_trait]
impl CloudProvider for Oracle {
    async fn machine_types(&self) -> Result<Vec<MachineType>, String> {
        self.machine_types_inner().await.map_err(text)
    }

    async fn create(&self, request: &CreateRequest<'_>) -> Result<Value, String> {
        self.create_inner(request).await.map_err(text)
    }

    async fn state(&self, data: &Value) -> Result<InstanceState, String> {
        let data = Data::of(data)?;
        let gone = InstanceState {
            phase: Phase::Gone,
            public_ip: None,
        };
        let Some(instance) = &data.instance else {
            return Ok(gone);
        };
        let i = match self.get(&format!("/instances/{instance}")).await {
            Ok(i) => i,
            Err(e) if e.not_found() => return Ok(gone),
            Err(e) => return Err(text(e)),
        };
        let phase = match i["lifecycleState"].as_str().unwrap_or_default() {
            "RUNNING" => Phase::Running,
            "STOPPING" | "STOPPED" => Phase::Stopped,
            "TERMINATING" | "TERMINATED" => Phase::Gone,
            _ => Phase::Starting,
        };
        let public_ip = if phase == Phase::Running {
            self.public_ip(&data.compartment, instance)
                .await
                .map_err(text)?
        } else {
            None
        };
        Ok(InstanceState { phase, public_ip })
    }

    async fn console(&self, data: &Value) -> Result<Option<String>, String> {
        let data = Data::of(data)?;
        let instance = data
            .instance
            .ok_or_else(|| tr!("the server has no instance"))?;
        self.console_inner(&instance).await.map(Some).map_err(text)
    }

    async fn set_rules(&self, data: &Value, rules: &[FirewallRule]) -> Result<(), String> {
        let data = Data::of(data)?;
        let nsg = data
            .nsg
            .ok_or_else(|| tr!("the server has no network security group"))?;
        self.sync_nsg(&nsg, &nsg_rules(rules)).await.map_err(text)
    }

    async fn delete(&self, data: &Value) -> Result<bool, String> {
        let data = Data::of(data)?;
        if let Some(instance) = &data.instance {
            match self.get(&format!("/instances/{instance}")).await {
                Ok(i) => match i["lifecycleState"].as_str() {
                    Some("TERMINATED") => {}
                    Some("TERMINATING") => return Ok(false),
                    _ => {
                        self.delete_path(&format!(
                            "/instances/{instance}?preserveBootVolume=false"
                        ))
                        .await
                        .map_err(text)?;
                        return Ok(false);
                    }
                },
                Err(e) if e.not_found() => {}
                Err(e) => return Err(text(e)),
            }
        }
        if let Some(nsg) = &data.nsg {
            match self
                .delete_path(&format!("/networkSecurityGroups/{nsg}"))
                .await
            {
                Ok(()) => {}
                Err(e) if e.not_found() => {}
                // Its VNIC is still being detached.
                Err(e) if e.status == 409 => return Ok(false),
                Err(e) => return Err(text(e)),
            }
        }
        Ok(true)
    }
}
