use std::time::Instant;

use vpn_i18n::tr;

use super::provider::provider_of;
use super::provision::minutes;
use crate::api::CloudServerStatus;
use crate::http::Shared;
pub(crate) fn spawn_delete(s: &Shared, id: String) {
    let s = s.clone();
    tokio::spawn(vpn_i18n::scoped(async move {
        if let Err(message) = delete(&s, &id).await {
            eprintln!("vpn-server: deleting server {id} failed: {message}");
            let kept = s
                .mutate(|st| {
                    if let Some(v) = st.cloud_server_mut(&id) {
                        v.server.status = CloudServerStatus::Failed;
                        v.server.message = Some(tr!(
                            "deleting it failed: {message}. Delete it again to retry, or forget it"
                        ));
                    }
                    Ok(())
                })
                .await;
            if let Err(e) = kept {
                eprintln!(
                    "vpn-server: server {id}: keeping that deleting it failed: {}",
                    e.body.message
                );
            }
        }
    }));
}

async fn delete(s: &Shared, id: &str) -> Result<(), String> {
    let t = s.cloud_timings;
    let deadline = Instant::now() + t.delete;
    let v = s
        .read(|st| st.cloud_server(id).cloned())
        .await
        .map_err(|e| e.body.message)?;
    let Some(v) = v.filter(|v| v.server.status == CloudServerStatus::Deleting) else {
        return Ok(());
    };
    let (_, provider) = provider_of(s, &v.server.provider)
        .await
        .map_err(|e| tr!("its provider: {e}", e = e.body.message))?;
    loop {
        match provider.delete(&v.provider_data).await {
            Ok(true) => break,
            Ok(false) => {}
            Err(e) if Instant::now() > deadline => return Err(e),
            Err(e) => eprintln!("vpn-server: deleting server {id}: {e}"),
        }
        if Instant::now() > deadline {
            return Err(tr!(
                "the provider did not finish within {} minutes",
                minutes(t.delete)
            ));
        }
        tokio::time::sleep(t.poll).await;
    }
    s.mutate(|st| {
        st.cloud_servers.retain(|v| v.server.id != id);
        Ok(())
    })
    .await
    .map_err(|e| e.body.message)
}
