use std::io::Write as _;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::{json, Value};
use vpn_i18n::tr;

use super::super::{CloudProvider, CreateRequest, InstanceState, Phase};
use super::client::{required, Aws, Params};
use super::error::{text, AwsError, AwsResult};
use super::network::Placement;
use super::xml::Element;
use super::{canonical_owner, DEFAULT_UBUNTU, USER_DATA_MAX};
use crate::api::{FirewallRule, MachineType};

/// An AMI to launch.
struct Image {
    id: String,
    /// Where the root volume is attached (`/dev/sda1`), to size it.
    root_device: String,
}

/// What launching an instance type takes to know of it.
struct TypeInfo {
    /// `x86_64` or `arm64`.
    arch: &'static str,
    /// Whether it runs on CPU credits (`t2`, `t3`, `t4g`, ...).
    burstable: bool,
}

impl Aws {
    /// What `instance_type` runs, and how.
    async fn type_info(&self, instance_type: &str) -> AwsResult<TypeInfo> {
        let mut params = Params::default();
        params.set("InstanceType.1", instance_type);
        let found = self.call("DescribeInstanceTypes", &params).await?;
        let item = found.items("instanceTypeSet").next();
        let archs: Vec<&str> = item
            .into_iter()
            .flat_map(|t| t.items("processorInfo/supportedArchitectures"))
            .map(|a| a.text.trim())
            .collect();
        let arch = if archs.contains(&"x86_64") {
            "x86_64"
        } else if archs.contains(&"arm64") {
            "arm64"
        } else {
            return Err(AwsError::local(tr!(
                "{instance_type} is no x86_64 or arm64 instance type in {}",
                self.config.region
            )));
        };
        Ok(TypeInfo {
            arch,
            burstable: item.and_then(|t| t.text_at("burstablePerformanceSupported"))
                == Some("true"),
        })
    }

    /// The configured image, or the newest Canonical Ubuntu one for `instance_type`, which
    /// runs `arch`.
    async fn image(&self, instance_type: &str, arch: &str) -> AwsResult<Image> {
        let mut params = Params::default();
        let version = self
            .config
            .ubuntu_version
            .as_deref()
            .unwrap_or(DEFAULT_UBUNTU);
        if let Some(image) = &self.config.image {
            params.set("ImageId.1", image);
        } else {
            let deb_arch = if arch == "arm64" { "arm64" } else { "amd64" };
            params
                .set("Owner.1", canonical_owner(&self.config.region))
                // `hvm-ssd` and `hvm-ssd-gp3`; not the Pro, minimal or testing images.
                .filter(
                    1,
                    "name",
                    &format!("ubuntu/images/hvm-ssd*/ubuntu-*-{version}-{deb_arch}-server-*"),
                )
                .filter(2, "architecture", arch)
                .filter(3, "state", "available");
        }
        let found = self.call("DescribeImages", &params).await?;
        let newest = found
            .items("imagesSet")
            .max_by_key(|i| i.text_at("creationDate").unwrap_or_default());
        let Some(image) = newest else {
            let region = &self.config.region;
            return Err(AwsError::local(if let Some(image) = &self.config.image {
                tr!("there is no image {image} in {region}")
            } else {
                tr!("no Canonical Ubuntu {version} image for {instance_type} in {region}")
            }));
        };
        Ok(Image {
            id: required(image, "imageId")?.to_string(),
            root_device: required(image, "rootDeviceName")?.to_string(),
        })
    }

    /// The instance `id`; `None` once EC2 has forgotten it.
    async fn instance(&self, id: &str) -> AwsResult<Option<Element>> {
        let mut params = Params::default();
        params.set("InstanceId.1", id);
        match self.call("DescribeInstances", &params).await {
            Ok(found) => Ok(found
                .items("reservationSet")
                .flat_map(|r| r.items("instancesSet"))
                .find(|i| i.text_at("instanceId") == Some(id))
                .cloned()),
            Err(e) if e.is("InvalidInstanceID.NotFound") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Launch the server in the first of `placements` that has capacity; its instance id.
    async fn launch(
        &self,
        request: &CreateRequest<'_>,
        placements: &[Placement],
        group: &str,
    ) -> AwsResult<String> {
        let instance_type = &request.machine.name;
        let info = self.type_info(instance_type).await?;
        let image = self.image(instance_type, info.arch).await?;
        let mut params = Params::default();
        params
            .set("ImageId", &image.id)
            .set("InstanceType", instance_type)
            .set("MinCount", 1)
            .set("MaxCount", 1)
            // Only the first-boot script: no key pair for the image's default user.
            .set("UserData", user_data(request.user_data)?)
            .set("NetworkInterface.1.DeviceIndex", 0)
            .set("NetworkInterface.1.AssociatePublicIpAddress", true)
            .set("NetworkInterface.1.DeleteOnTermination", true)
            .set("NetworkInterface.1.SecurityGroupId.1", group)
            .set("MetadataOptions.HttpTokens", "required")
            .set("MetadataOptions.HttpEndpoint", "enabled")
            .tags(1, "instance", request.name, request.id)
            .tags(2, "volume", request.name, request.id)
            .tags(3, "network-interface", request.name, request.id);
        if let Some(gb) = self.config.boot_volume_gb {
            params
                .set("BlockDeviceMapping.1.DeviceName", &image.root_device)
                .set("BlockDeviceMapping.1.Ebs.VolumeSize", gb)
                .set("BlockDeviceMapping.1.Ebs.VolumeType", "gp3")
                .set("BlockDeviceMapping.1.Ebs.DeleteOnTermination", true);
        }
        if info.burstable {
            // Not `unlimited` (the default of t3 and newer), which bills CPU beyond the credits.
            params.set("CreditSpecification.CpuCredits", "standard");
        }
        // Capacity differs between availability zones: try each until one takes it.
        let mut errors = Vec::new();
        for placement in placements {
            let mut params = params.clone();
            params
                .set("NetworkInterface.1.SubnetId", &placement.subnet)
                // The same launch, if a retry repeats it.
                .set(
                    "ClientToken",
                    format!("{}-{}", request.id, placement.subnet),
                );
            match self.call("RunInstances", &params).await {
                Ok(run) => {
                    let instance = run
                        .items("instancesSet")
                        .find_map(|i| i.text_at("instanceId"))
                        .ok_or_else(|| AwsError::local(tr!("AWS sent no instanceId")))?;
                    return Ok(instance.to_string());
                }
                Err(e) if e.zone_capacity() => errors.push(format!("{}: {e}", placement.zone)),
                Err(e) => return Err(e),
            }
        }
        Err(AwsError::local(tr!(
            "no availability zone could launch {instance_type}: {}",
            errors.join("; ")
        )))
    }

    async fn create_inner(&self, request: &CreateRequest<'_>) -> AwsResult<Value> {
        let network = self.network().await?;
        let group = self.create_group(request, &network.vpc).await?;
        let launched = async {
            self.sync_group(&group, request.rules).await?;
            let instance = self.launch(request, &network.placements, &group).await?;
            // EC2 is eventually consistent: until the instance shows, "not found" would read
            // as deleted.
            for _ in 0..30 {
                if self.instance(&instance).await?.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Ok(instance)
        }
        .await;
        match launched {
            Ok(instance) => Ok(json!({
                "region": self.config.region, "instance": instance, "group": group,
            })),
            Err(e) => {
                let mut params = Params::default();
                params.set("GroupId", &group);
                if let Err(cleanup) = self.call("DeleteSecurityGroup", &params).await {
                    eprintln!(
                        "vpn-server: could not delete security group {group} again: {cleanup}"
                    );
                }
                Err(e)
            }
        }
    }

    /// The serial console's output: the newest of it where the instance type keeps that,
    /// else what EC2 captured last.
    async fn console_inner(&self, instance: &str) -> AwsResult<String> {
        let mut params = Params::default();
        params.set("InstanceId", instance).set("Latest", true);
        let output = match self.call("GetConsoleOutput", &params).await {
            Ok(output) => output,
            Err(e) if e.is("UnsupportedOperation") => {
                let mut params = Params::default();
                params.set("InstanceId", instance);
                self.call("GetConsoleOutput", &params).await?
            }
            Err(e) => return Err(e),
        };
        let Some(encoded) = output.text_at("output") else {
            return Ok(String::new());
        };
        let encoded: String = encoded.split_whitespace().collect();
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|e| AwsError::local(tr!("reading the console: {e}")))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// The first-boot script as EC2 takes it: base64, gzipped if it is too long otherwise
/// (cloud-init unpacks it).
fn user_data(script: &str) -> AwsResult<String> {
    if script.len() <= USER_DATA_MAX {
        return Ok(STANDARD.encode(script));
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    let packed = gz
        .write_all(script.as_bytes())
        .and_then(|()| gz.finish())
        .map_err(|e| AwsError::local(tr!("compressing the first-boot script: {e}")))?;
    if packed.len() > USER_DATA_MAX {
        return Err(AwsError::local(tr!(
            "the first-boot script is too long for AWS even compressed: use fewer firewall rules"
        )));
    }
    Ok(STANDARD.encode(packed))
}

/// What the provider kept for a server.
struct Data {
    /// The region it is in; the account's, for servers that didn't record it.
    region: Option<String>,
    instance: Option<String>,
    group: Option<String>,
}

impl Data {
    fn of(v: &Value) -> Result<Self, String> {
        if !v.is_object() {
            return Err(tr!("the server has no AWS data"));
        }
        let s = |k: &str| v[k].as_str().map(str::to_string);
        Ok(Self {
            region: s("region"),
            instance: s("instance"),
            group: s("group"),
        })
    }
}

impl Aws {
    /// The account in the region of the server of `data`.
    fn for_server(&self, data: &Value) -> Result<(Self, Data), String> {
        let data = Data::of(data)?;
        let region = data.region.as_deref().unwrap_or(&self.config.region);
        Ok((self.in_region(region), data))
    }
}

#[async_trait]
impl CloudProvider for Aws {
    async fn machine_types(&self) -> Result<Vec<MachineType>, String> {
        self.machine_types_inner().await.map_err(text)
    }

    async fn create(&self, request: &CreateRequest<'_>) -> Result<Value, String> {
        self.create_inner(request).await.map_err(text)
    }

    async fn state(&self, data: &Value) -> Result<InstanceState, String> {
        let (aws, data) = self.for_server(data)?;
        let gone = InstanceState {
            phase: Phase::Gone,
            public_ip: None,
        };
        let Some(id) = &data.instance else {
            return Ok(gone);
        };
        let Some(i) = aws.instance(id).await.map_err(text)? else {
            return Ok(gone);
        };
        let phase = match i.text_at("instanceState/name").unwrap_or_default() {
            "running" => Phase::Running,
            "stopping" | "stopped" => Phase::Stopped,
            "shutting-down" | "terminated" => Phase::Gone,
            _ => Phase::Starting,
        };
        let public_ip = (phase == Phase::Running)
            .then(|| i.text_at("ipAddress").map(str::to_string))
            .flatten();
        Ok(InstanceState { phase, public_ip })
    }

    async fn console(&self, data: &Value) -> Result<Option<String>, String> {
        let (aws, data) = self.for_server(data)?;
        let instance = data
            .instance
            .ok_or_else(|| tr!("the server has no instance"))?;
        aws.console_inner(&instance).await.map(Some).map_err(text)
    }

    async fn set_rules(&self, data: &Value, rules: &[FirewallRule]) -> Result<(), String> {
        let (aws, data) = self.for_server(data)?;
        let group = data
            .group
            .ok_or_else(|| tr!("the server has no security group"))?;
        aws.sync_group(&group, rules).await.map_err(text)
    }

    async fn delete(&self, data: &Value) -> Result<bool, String> {
        let (aws, data) = self.for_server(data)?;
        if let Some(id) = &data.instance {
            if let Some(i) = aws.instance(id).await.map_err(text)? {
                match i.text_at("instanceState/name") {
                    Some("terminated") => {}
                    Some("shutting-down") => return Ok(false),
                    _ => {
                        let mut params = Params::default();
                        params.set("InstanceId.1", id);
                        aws.call("TerminateInstances", &params)
                            .await
                            .map_err(text)?;
                        return Ok(false);
                    }
                }
            }
        }
        if let Some(group) = &data.group {
            let mut params = Params::default();
            params.set("GroupId", group);
            match aws.call("DeleteSecurityGroup", &params).await {
                Ok(_) => {}
                Err(e) if e.is("InvalidGroup.NotFound") => {}
                // Its network interface is still being deleted.
                Err(e) if e.is("DependencyViolation") => return Ok(false),
                Err(e) => return Err(text(e)),
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use flate2::read::GzDecoder;

    use super::*;

    #[test]
    fn long_user_data_is_gzipped() {
        let short = "#!/bin/bash\necho hi\n";
        assert_eq!(
            STANDARD.decode(user_data(short).unwrap()).unwrap(),
            short.as_bytes()
        );

        let long = format!("#!/bin/bash\n{}", "# a comment that repeats\n".repeat(2000));
        assert!(long.len() > USER_DATA_MAX);
        let packed = STANDARD.decode(user_data(&long).unwrap()).unwrap();
        assert!(packed.len() <= USER_DATA_MAX);
        let mut unpacked = String::new();
        GzDecoder::new(packed.as_slice())
            .read_to_string(&mut unpacked)
            .unwrap();
        assert_eq!(unpacked, long);
    }
}
