use std::sync::Arc;

use anyhow::Result;
use tb_api::ClashApiServer;
use tb_config::KernelConfig;
use tb_dns::DnsEngine;
use tb_inbound::InboundServer;
use tb_outbound::OutboundManager;
use tb_procmap::ProcessMapper;
use tb_router::Router;
use tb_tun::TunManager;

pub struct RunningKernel {
    pub outbounds: Arc<OutboundManager>,
    pub dns: Arc<DnsEngine>,
    pub router: Arc<Router>,
    pub clash_api: Option<ClashApiServer>,
    inbounds: InboundServer,
    tun: TunManager,
}

impl RunningKernel {
    pub async fn start(cfg: KernelConfig) -> Result<Self> {
        cfg.validate()?;
        let rule_sets = Router::load_rule_sets(&cfg)?;
        let outbounds = OutboundManager::from_kernel_config(&cfg)?;
        let dns = DnsEngine::from_kernel_config(&cfg, Arc::clone(&outbounds), Arc::clone(&rule_sets))?;
        let dns_resolver: Arc<dyn tb_outbound::OutboundDomainResolver> = Arc::clone(&dns) as _;
        outbounds.set_domain_resolver(Arc::downgrade(&dns_resolver));
        let router = Router::from_kernel_config(
            &cfg,
            Arc::clone(&dns),
            Arc::clone(&outbounds),
            rule_sets,
        )?;
        let proc_mapper = Arc::new(ProcessMapper::new());

        // Start inbounds & TUN first, then bind Clash API last so external readiness probes see
        // `/version` only once every listener and TUN device is 100% live!
        let inbounds = InboundServer::start_all(
            &cfg,
            Arc::clone(&router),
            Arc::clone(&outbounds),
            Arc::clone(&proc_mapper),
        )
        .await?;

        let tun = TunManager::start_all(
            &cfg,
            Arc::clone(&router),
            Arc::clone(&outbounds),
            proc_mapper,
        )
        .await?;

        let clash_api =
            ClashApiServer::start(&cfg, Arc::clone(&outbounds), Some(Arc::clone(&router))).await?;

        Ok(Self {
            outbounds,
            dns,
            router,
            clash_api,
            inbounds,
            tun,
        })
    }

    pub fn shutdown(&mut self) {
        if let Some(api) = &mut self.clash_api {
            api.shutdown();
        }
        self.inbounds.shutdown();
        self.tun.shutdown();
    }
}

impl Drop for RunningKernel {
    fn drop(&mut self) {
        self.shutdown();
    }
}
