use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

pub const PLANNER_SHA256: &str = "d18b3d9da5d149d2e2e28a7b5322190d275c4fcff87aecae3a4b2cb331510d3e";
pub const PLANNER_TEST_SHA256: &str = "481a09d9832bf1ba170815b8420daf1fe91bef08f6ef856ea4562941f055ead9";
pub const MAX_DIFFERENTIAL_BYTES: u64 = 1_048_576;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Policy { Raid5, Raid6 }

impl Policy {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        match value { "raid5" => Ok(Self::Raid5), "raid6" => Ok(Self::Raid6), _ => Err("invalid_policy") }
    }
    pub fn name(self) -> &'static str { if self == Self::Raid5 { "raid5" } else { "raid6" } }
    fn parity(self) -> usize { if self == Self::Raid5 { 1 } else { 2 } }
}

#[derive(Clone, Debug)]
pub struct Request {
    pub nodes: usize,
    pub devices: Vec<Vec<f64>>,
    pub policy: Policy,
    pub reserve: f64,
    pub layout: Option<(usize, usize)>,
    pub repair_headroom: usize,
    pub metadata_voters: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct Reference {
    pub nodes: usize, pub policy: Policy, pub k: usize, pub m: usize, pub width: usize,
    pub capacities: Vec<f64>, pub devices: Vec<Vec<f64>>, pub raw: f64, pub reserve: f64,
    pub cold_nominal: f64, pub cold_planned: f64, pub cold_balanced: f64,
    pub cold_planned_physical: f64, pub cold_stranded: f64, pub topology_stranded: f64,
    pub repair_extra: f64, pub unallocated: f64, pub hot_nominal: f64, pub hot_planned: f64,
    pub cold_repair_one: Option<f64>, pub cold_repair_two: Option<f64>,
    pub hot_repair_one: Option<f64>, pub hot_repair_two: Option<f64>,
    pub device_bound: Option<f64>, pub device_fits: bool, pub voters: usize,
}

fn finite_positive(values: impl Iterator<Item=f64>) -> bool {
    values.into_iter().all(|v| v.is_finite() && v > 0.0)
}

fn finite_nonnegative(values: impl Iterator<Item=f64>) -> bool {
    values.into_iter().all(|v| v.is_finite() && v >= 0.0)
}

fn sum(values: impl Iterator<Item=f64>) -> f64 {
    let (mut result, mut correction) = (0.0, 0.0);
    for value in values { let next = result + value; correction += if result.abs() >= value.abs() { (result-next)+value } else { (value-next)+result }; result = next; }
    result + correction
}

pub fn geometry(nodes: usize, policy: Policy, headroom: usize) -> Result<(usize,usize), &'static str> {
    if nodes < 2 { return Err("nodes_below_minimum"); }
    let m = policy.parity();
    if nodes < m + 1 { return Err("policy_unavailable"); }
    if headroom > 2 || headroom > m { return Err("invalid_repair_headroom"); }
    let base = match (nodes, policy) {
        (2, Policy::Raid5) => 1, (3, Policy::Raid5) => 2, (3, Policy::Raid6) => 1,
        (4, Policy::Raid5) => 3, (4, Policy::Raid6) => 2, (5, Policy::Raid6) => 3,
        (_, _) if nodes >= 5 && policy == Policy::Raid5 => 4,
        (_, _) if nodes >= 6 && policy == Policy::Raid6 => 4,
        _ => return Err("policy_unavailable"),
    };
    let available = nodes.checked_sub(m + headroom).ok_or("layout_does_not_fit")?;
    let k = base.min(available);
    if k == 0 || nodes - (k+m) < headroom { return Err("layout_does_not_fit"); }
    Ok((k,m))
}

pub fn max_shard_volume(capacities: &[f64], width: usize) -> Result<f64, &'static str> {
    if width == 0 || !finite_nonnegative(capacities.iter().copied()) || width > capacities.iter().filter(|v| **v > 0.0).count() { return Err("invalid_capacity_geometry"); }
    let mut ordered = capacities.to_vec();
    ordered.sort_by(f64::total_cmp);
    let mut prefix = Vec::with_capacity(ordered.len()+1); prefix.push(0.0);
    for value in &ordered { prefix.push(sum([*prefix.last().unwrap(), *value].into_iter())); }
    let first = ordered.len() - width + 1;
    for count in first..=ordered.len() {
        let candidate = prefix[count] / (width + count - ordered.len()) as f64;
        if count == ordered.len() || candidate <= ordered[count] + 16.0*f64::EPSILON*candidate.abs().max(ordered[count].abs()).max(1.0) {
            return Ok(candidate.max(0.0));
        }
    }
    Err("waterfill_failed")
}

fn repair_bound(capacities: &[f64], k: usize, m: usize, failures: usize) -> Result<Option<f64>, &'static str> {
    if failures == 0 || failures > capacities.len() { return Err("invalid_failure_count"); }
    let width = k+m;
    if failures > m || capacities.len()-failures < width { return Ok(None); }
    let mut ordered = capacities.to_vec(); ordered.sort_by(f64::total_cmp); ordered.truncate(ordered.len()-failures);
    Ok(Some(max_shard_volume(&ordered, width)? * k as f64))
}

fn device_bound(devices: &[Vec<f64>], k: usize, m: usize) -> Result<Option<f64>, &'static str> {
    let capacities: Vec<f64> = devices.iter().map(|d| sum(d.iter().copied())).collect();
    if devices.iter().all(|d| d.len()==1) { return repair_bound(&capacities,k,m,1); }
    let mut worst = f64::INFINITY;
    for (node, disks) in devices.iter().enumerate() {
        let largest = disks.iter().enumerate().max_by(|a,b| a.1.total_cmp(b.1)).unwrap().0;
        let mut remaining = capacities.clone();
        remaining[node] = sum(disks.iter().enumerate().filter(|(i,_)| *i!=largest).map(|(_,v)|*v));
        if remaining.iter().filter(|v| **v>0.0).count() < k+m { return Ok(None); }
        worst = worst.min(max_shard_volume(&remaining,k+m)? * k as f64);
    }
    Ok(Some(worst))
}

pub fn calculate(request: &Request) -> Result<Reference, &'static str> {
    if request.nodes < 2 || request.devices.len()!=request.nodes || request.devices.iter().any(Vec::is_empty) || !finite_positive(request.devices.iter().flatten().copied()) { return Err("invalid_storage_topology"); }
    if !request.reserve.is_finite() || request.reserve < 0.0 || request.reserve >= 1.0 { return Err("invalid_reserve"); }
    let (k,m) = if let Some((k,m))=request.layout {
        if m!=request.policy.parity() || k==0 || k>4 || k+m>request.nodes { return Err("invalid_layout"); }
        (k,m)
    } else { geometry(request.nodes,request.policy,request.repair_headroom)? };
    if request.repair_headroom > m || request.nodes-(k+m) < request.repair_headroom { return Err("layout_does_not_fit"); }
    let allowed_voters: &[usize] = if request.nodes==2 { &[2,3] } else if request.nodes<=4 { &[3] } else { &[3,5] };
    let voters = request.metadata_voters.unwrap_or(if request.nodes==2 {2} else if request.nodes<=4 {3} else {5});
    if !allowed_voters.contains(&voters) { return Err("invalid_metadata_voters"); }
    let capacities: Vec<f64> = request.devices.iter().map(|v|sum(v.iter().copied())).collect();
    let raw=sum(capacities.iter().copied());
    if !finite_positive(capacities.iter().copied()) || !raw.is_finite() || raw <= 0.0 { return Err("capacity_overflow"); }
    let width=k+m;
    let cold_shard=max_shard_volume(&capacities,width)?; let cold_balanced=cold_shard*width as f64; let cold_nominal=cold_shard*k as f64;
    let target: Vec<f64>=capacities.iter().map(|v|v*(1.0-request.reserve)).collect();
    let target_shard=max_shard_volume(&target,width)?; let target_physical=target_shard*width as f64; let target_logical=target_shard*k as f64;
    let cold_repair_one=repair_bound(&capacities,k,m,1)?;
    let cold_repair_two=if request.nodes>=3 {repair_bound(&capacities,k,m,2)?} else {None};
    let required=if request.repair_headroom==2 {cold_repair_two} else if request.repair_headroom==1 {cold_repair_one} else {None};
    if request.repair_headroom>0 && required.is_none() { return Err("repair_impossible"); }
    let cold_planned=required.map_or(target_logical,|v|target_logical.min(v)); let cold_planned_physical=cold_planned*width as f64/k as f64;
    let hot_replicas=m+1; let hot_nominal=max_shard_volume(&capacities,hot_replicas)?; let hot_target=max_shard_volume(&target,hot_replicas)?;
    let hot_repair_one=repair_bound(&capacities,1,hot_replicas-1,1)?;
    let hot_repair_two=if request.nodes>=3 {repair_bound(&capacities,1,hot_replicas-1,2)?} else {None};
    let hot_required=if request.repair_headroom==2 {hot_repair_two} else if request.repair_headroom==1 {hot_repair_one} else {None};
    let hot_planned=hot_required.map_or(hot_target,|v|hot_target.min(v));
    let bound=device_bound(&request.devices,k,m)?; let fits=bound.is_some_and(|v|cold_planned<=v+1e-9);
    Ok(Reference { nodes:request.nodes,policy:request.policy,k,m,width,capacities,devices:request.devices.clone(),raw,reserve:request.reserve,
        cold_nominal,cold_planned,cold_balanced,cold_planned_physical,cold_stranded:raw-cold_balanced,
        topology_stranded:(sum(target.iter().copied())-target_physical).max(0.0),repair_extra:(target_physical-cold_planned_physical).max(0.0),
        unallocated:(raw-cold_planned_physical).max(0.0),hot_nominal,hot_planned,cold_repair_one,cold_repair_two,hot_repair_one,hot_repair_two,
        device_bound:bound,device_fits:fits,voters })
}

#[derive(Clone, Debug)]
enum Json { Null, Bool(bool), Number(f64), String(String), Array(Vec<Json>), Object(BTreeMap<String,Json>) }

struct Parser<'a> { bytes:&'a [u8], at:usize, depth:usize }
impl<'a> Parser<'a> {
    fn ws(&mut self) { while self.at<self.bytes.len() && matches!(self.bytes[self.at],b' '|b'\t'|b'\n'|b'\r'){self.at+=1;} }
    fn value(&mut self)->Result<Json,()> {
        self.ws(); if self.depth>=64{return Err(());} self.depth+=1;
        let result=match self.bytes.get(self.at) {
            Some(b'n') if self.take(b"null")=>Ok(Json::Null), Some(b't') if self.take(b"true")=>Ok(Json::Bool(true)), Some(b'f') if self.take(b"false")=>Ok(Json::Bool(false)),
            Some(b'\"')=>self.string().map(Json::String), Some(b'[')=>self.array(), Some(b'{')=>self.object(), Some(b'-'|b'0'..=b'9')=>self.number().map(Json::Number), _=>Err(()) };
        self.depth-=1; result
    }
    fn take(&mut self,text:&[u8])->bool { if self.bytes.get(self.at..self.at+text.len())==Some(text){self.at+=text.len();true}else{false} }
    fn string(&mut self)->Result<String,()> { self.at+=1; let mut out=String::new(); while let Some(&b)=self.bytes.get(self.at){self.at+=1;match b{b'\"'=>return Ok(out),b'\\'=>{let e=*self.bytes.get(self.at).ok_or(())?;self.at+=1;match e{b'\"'=>out.push('\"'),b'\\'=>out.push('\\'),b'/'=>out.push('/'),b'b'=>out.push('\x08'),b'f'=>out.push('\x0c'),b'n'=>out.push('\n'),b'r'=>out.push('\r'),b't'=>out.push('\t'),b'u'=>{let end=self.at+4;let hex=std::str::from_utf8(self.bytes.get(self.at..end).ok_or(())?).map_err(|_|())?;self.at=end;let cp=u16::from_str_radix(hex,16).map_err(|_|())?;let ch=char::from_u32(cp as u32).ok_or(())?;out.push(ch)},_=>return Err(())}},0..=31=>return Err(()),_=>{let start=self.at-1;let width=utf8_width(b).ok_or(())?;let end=start+width;let text=std::str::from_utf8(self.bytes.get(start..end).ok_or(())?).map_err(|_|())?;out.push_str(text);self.at=end;}}}Err(()) }
    fn number(&mut self)->Result<f64,()> { let start=self.at;if self.bytes.get(self.at)==Some(&b'-'){self.at+=1;}if self.bytes.get(self.at)==Some(&b'0'){self.at+=1;if matches!(self.bytes.get(self.at),Some(b'0'..=b'9')){return Err(());}}else{let before=self.at;while matches!(self.bytes.get(self.at),Some(b'0'..=b'9')){self.at+=1;}if before==self.at{return Err(());}}if self.bytes.get(self.at)==Some(&b'.'){self.at+=1;let before=self.at;while matches!(self.bytes.get(self.at),Some(b'0'..=b'9')){self.at+=1;}if before==self.at{return Err(());}}if matches!(self.bytes.get(self.at),Some(b'e'|b'E')){self.at+=1;if matches!(self.bytes.get(self.at),Some(b'+'|b'-')){self.at+=1;}let before=self.at;while matches!(self.bytes.get(self.at),Some(b'0'..=b'9')){self.at+=1;}if before==self.at{return Err(());}}let n=std::str::from_utf8(&self.bytes[start..self.at]).map_err(|_|())?.parse::<f64>().map_err(|_|())?;if n.is_finite(){Ok(n)}else{Err(())} }
    fn array(&mut self)->Result<Json,()> {self.at+=1;let mut a=Vec::new();self.ws();if self.bytes.get(self.at)==Some(&b']'){self.at+=1;return Ok(Json::Array(a));}loop{a.push(self.value()?);self.ws();match self.bytes.get(self.at){Some(b',')=>self.at+=1,Some(b']')=>{self.at+=1;return Ok(Json::Array(a))},_=>return Err(())}}}
    fn object(&mut self)->Result<Json,()> {self.at+=1;let mut o=BTreeMap::new();self.ws();if self.bytes.get(self.at)==Some(&b'}'){self.at+=1;return Ok(Json::Object(o));}loop{self.ws();if self.bytes.get(self.at)!=Some(&b'\"'){return Err(());}let key=self.string()?;self.ws();if self.bytes.get(self.at)!=Some(&b':'){return Err(());}self.at+=1;let value=self.value()?;if o.insert(key,value).is_some(){return Err(());}self.ws();match self.bytes.get(self.at){Some(b',')=>self.at+=1,Some(b'}')=>{self.at+=1;return Ok(Json::Object(o))},_=>return Err(())}}}
}
fn utf8_width(b:u8)->Option<usize>{match b{0..=127=>Some(1),194..=223=>Some(2),224..=239=>Some(3),240..=244=>Some(4),_=>None}}
fn parse_json(bytes:&[u8])->Result<Json,()> { if bytes.len() as u64>MAX_DIFFERENTIAL_BYTES{return Err(());}let mut p=Parser{bytes,at:0,depth:0};let v=p.value()?;p.ws();if p.at==bytes.len(){Ok(v)}else{Err(())} }

fn object(value:&Json)->Result<&BTreeMap<String,Json>,()>{if let Json::Object(v)=value{Ok(v)}else{Err(())}}
fn number(map:&BTreeMap<String,Json>,key:&str)->Result<f64,()>{if let Some(Json::Number(v))=map.get(key){Ok(*v)}else{Err(())}}
fn integer(map:&BTreeMap<String,Json>,key:&str)->Result<usize,()>{let v=number(map,key)?;if v>=0.0&&v.fract()==0.0&&v<=usize::MAX as f64{Ok(v as usize)}else{Err(())}}
fn boolean(map:&BTreeMap<String,Json>,key:&str)->Result<bool,()>{if let Some(Json::Bool(v))=map.get(key){Ok(*v)}else{Err(())}}
fn string_value<'a>(map:&'a BTreeMap<String,Json>,key:&str)->Result<&'a str,()>{if let Some(Json::String(v))=map.get(key){Ok(v)}else{Err(())}}
fn optional_number(map:&BTreeMap<String,Json>,key:&str)->Result<Option<f64>,()>{match map.get(key){Some(Json::Null)=>Ok(None),Some(Json::Number(v))=>Ok(Some(*v)),_=>Err(())}}
fn close(a:f64,b:f64)->bool{(a-b).abs()<=128.0*f64::EPSILON*a.abs().max(b.abs()).max(1.0)}
fn close_scaled(a:f64,b:f64,scale:f64,nodes:usize)->bool{(a-b).abs()<=(nodes as f64).max(128.0)*f64::EPSILON*a.abs().max(b.abs()).max(scale).max(1.0)}
fn same_optional(a:Option<f64>,b:Option<f64>)->bool{match(a,b){(Some(x),Some(y))=>close(x,y),(None,None)=>true,_=>false}}

fn expected_caveat(reference:&Reference,request:&Request)->String {
    let mut values=Vec::new();
    if reference.nodes==2&&reference.voters==2{values.push("Two storage nodes need an independent third metadata voter for one-node service HA.");}
    if reference.nodes==reference.width{values.push("No spare host remains for full-layout repair until a host returns or is replaced.");}
    if reference.m==2&&(reference.voters-1)/2<2{values.push("Data tolerates two host losses, but metadata quorum does not tolerate two voter losses.");}
    if request.repair_headroom==0&&reference.cold_repair_one.map_or(true,|v|reference.cold_planned>v){values.push("The COLD endpoint survives one data-domain loss but cannot fully repair in place at this fill level.");}
    if request.repair_headroom==0&&reference.hot_repair_one.map_or(true,|v|reference.hot_planned>v){values.push("The HOT endpoint survives one data-domain loss but cannot fully repair in place at this fill level.");}
    if !reference.device_fits{values.push("The COLD planned endpoint exceeds the post-device-loss full-width capacity upper bound; device-loss self-heal is not claimed.");}
    values.push("Metadata voter tolerance is count-only until independent voter placement is certified.");
    values.push("COLD-only and HOT-only values are endpoints; mixed workloads are admitted by measured physical bytes.");
    values.join(" ")
}

const PYTHON_KEYS: &[&str] = &[
 "capacity_model_scope","caveat","cold_balanced_physical_tb","cold_layout_efficiency","cold_nominal_logical_tb","cold_plan_fits_post_device_loss_bound","cold_planned_logical_tb","cold_planned_physical_tb","cold_post_device_loss_capacity_upper_bound_tb","cold_repair_bound_after_one_host_tb","cold_repair_bound_after_two_hosts_tb","cold_stranded_raw_tb","coldify_extra_raw_per_logical","coldify_peak_raw_per_logical","configured_free_space_tb","data_domain_failures_tolerated","device_failure_capacity_analysis","edition","enterprise_license_required","external_metadata_voters","free_space_target_fraction","hot_format","hot_nominal_logical_tb","hot_planned_logical_tb","hot_repair_bound_after_one_host_tb","hot_repair_bound_after_two_hosts_tb","hot_replicas","k","m","metadata_placement_certified","metadata_voter_failures_tolerated","metadata_voters","node_capacities_tb","node_devices_tb","nodes","policy","raw_tb","repair_headroom","repair_headroom_extra_tb","stripe_width","topology_stranded_after_target_tb","total_unallocated_raw_fraction","total_unallocated_raw_tb","unused_failure_domains"
];

pub fn compare_python(reference:&Reference, request:&Request, bytes:&[u8])->Result<(),()> {
    let parsed=parse_json(bytes)?;let map=object(&parsed)?;
    if map.len()!=PYTHON_KEYS.len() || PYTHON_KEYS.iter().any(|k|!map.contains_key(*k)){return Err(());}
    if integer(map,"nodes")?!=reference.nodes||string_value(map,"policy")?!=reference.policy.name()||integer(map,"k")?!=reference.k||integer(map,"m")?!=reference.m||integer(map,"stripe_width")?!=reference.width||integer(map,"unused_failure_domains")?!=reference.nodes-reference.width||integer(map,"data_domain_failures_tolerated")?!=reference.m{return Err(());}
    if string_value(map,"edition")?!=if reference.nodes<=4{"Community"}else{"Enterprise"}||boolean(map,"enterprise_license_required")? != (reference.nodes>=5)||integer(map,"repair_headroom")?!=request.repair_headroom{return Err(());}
    let hot=reference.m+1;if string_value(map,"hot_format")?!=format!("REP{hot}")||integer(map,"hot_replicas")?!=hot{return Err(());}
    if string_value(map,"capacity_model_scope")?!="separate fully-COLD and fully-HOT endpoints"||string_value(map,"device_failure_capacity_analysis")?!="aggregate upper bound; concrete repair flow not certified"||boolean(map,"metadata_placement_certified")?||integer(map,"metadata_voters")?!=reference.voters||integer(map,"external_metadata_voters")?!=reference.voters.saturating_sub(reference.nodes)||integer(map,"metadata_voter_failures_tolerated")?!=(reference.voters-1)/2{return Err(());}
    let expected=[("raw_tb",reference.raw),("free_space_target_fraction",reference.reserve),("configured_free_space_tb",reference.reserve*reference.raw),("cold_nominal_logical_tb",reference.cold_nominal),("cold_planned_logical_tb",reference.cold_planned),("cold_layout_efficiency",reference.cold_nominal/reference.raw),("cold_balanced_physical_tb",reference.cold_balanced),("cold_planned_physical_tb",reference.cold_planned_physical),("hot_nominal_logical_tb",reference.hot_nominal),("hot_planned_logical_tb",reference.hot_planned),("coldify_extra_raw_per_logical",if reference.k==1{0.0}else{reference.width as f64/reference.k as f64}),("coldify_peak_raw_per_logical",if reference.k==1{hot as f64}else{hot as f64+reference.width as f64/reference.k as f64})];
    if expected.iter().any(|(k,v)|number(map,k).is_err()||!close(number(map,k).unwrap(),*v)){return Err(());}
    for (k,v) in [("cold_stranded_raw_tb",reference.cold_stranded),("topology_stranded_after_target_tb",reference.topology_stranded),("repair_headroom_extra_tb",reference.repair_extra),("total_unallocated_raw_tb",reference.unallocated)] {if number(map,k).is_err()||!close_scaled(number(map,k).unwrap(),v,reference.raw,reference.nodes){return Err(());}}
    if number(map,"total_unallocated_raw_fraction").is_err()||!close_scaled(number(map,"total_unallocated_raw_fraction").unwrap(),reference.unallocated/reference.raw,1.0,reference.nodes){return Err(());}
    for (key,want) in [("cold_repair_bound_after_one_host_tb",reference.cold_repair_one),("cold_repair_bound_after_two_hosts_tb",reference.cold_repair_two),("hot_repair_bound_after_one_host_tb",reference.hot_repair_one),("hot_repair_bound_after_two_hosts_tb",reference.hot_repair_two),("cold_post_device_loss_capacity_upper_bound_tb",reference.device_bound)] {if !same_optional(optional_number(map,key)?,want){return Err(());}}
    if boolean(map,"cold_plan_fits_post_device_loss_bound")?!=reference.device_fits{return Err(());}
    let caps=match map.get("node_capacities_tb"){Some(Json::Array(v))=>v,_=>return Err(())};if caps.len()!=reference.capacities.len()||caps.iter().zip(&reference.capacities).any(|(a,b)|!matches!(a,Json::Number(v) if close(*v,*b))){return Err(());}
    let devs=match map.get("node_devices_tb"){Some(Json::Array(v))=>v,_=>return Err(())};if devs.len()!=reference.devices.len(){return Err(());}for (got,want) in devs.iter().zip(&reference.devices){let got=match got{Json::Array(v)=>v,_=>return Err(())};if got.len()!=want.len()||got.iter().zip(want).any(|(a,b)|!matches!(a,Json::Number(v) if close(*v,*b))){return Err(());}}
    match map.get("caveat"){Some(Json::String(value))if value==&expected_caveat(reference,request)=>Ok(()),_=>Err(())}
}

pub fn verify_blob(path:&Path, expected:&str)->Result<(),()> { let bytes=fs::read(path).map_err(|_|())?;if sha256_hex(&bytes)==expected{Ok(())}else{Err(())} }

pub fn canonical_output(reference:Option<&Reference>, policy:Option<Policy>, blobs:bool, differential:bool, reason:Option<&str>)->String {
    let accepted=reference.is_some()&&blobs&&differential;let nodes=reference.map(|r|r.nodes);let runtime_validated=accepted&&nodes.is_some_and(|n|(2..=4).contains(&n));let calculation_only=!runtime_validated;
    let mut out=String::new();out.push_str("{\n  \"schema_version\": 1,\n  \"profile\": \"planner-reference\",\n");
    writeln!(out,"  \"status\": \"{}\",",if accepted{"validated"}else{"rejected"}).unwrap();
    if let Some(n)=nodes{writeln!(out,"  \"nodes\": {n},").unwrap();}else{out.push_str("  \"nodes\": null,\n");}
    if let Some(p)=policy{writeln!(out,"  \"policy\": \"{}\",",p.name()).unwrap();}else{out.push_str("  \"policy\": null,\n");}
    writeln!(out,"  \"calculation_only\": {calculation_only},\n  \"runtime_validated\": {runtime_validated},\n  \"python_blobs_verified\": {blobs},\n  \"differential_validated\": {differential},").unwrap();
    if let Some(r)=reference.filter(|_|accepted){let cold=if r.k==1{format!("REP{}",r.m+1)}else{format!("{}+{}",r.k,r.m)};writeln!(out,"  \"geometry\": {{\"cold\": \"{cold}\", \"hot\": \"REP{}\", \"k\": {}, \"m\": {}, \"stripe_width\": {}}},",r.m+1,r.k,r.m,r.width).unwrap();}else{out.push_str("  \"geometry\": null,\n");}
    if let Some(value)=reason{writeln!(out,"  \"reason\": \"{value}\",").unwrap();}
    out.push_str("  \"authorizations\": {\"device_formatting\": false, \"ha\": false, \"membership\": false, \"placement\": false, \"repair\": false, \"runtime_support\": false, \"service\": false}\n}\n");out
}

pub fn sha256_hex(input:&[u8])->String {
    const K:[u32;64]=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let mut data=input.to_vec();let bit_len=(data.len() as u64)*8;data.push(0x80);while data.len()%64!=56{data.push(0);}data.extend_from_slice(&bit_len.to_be_bytes());
    let mut h=[0x6a09e667u32,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    for chunk in data.chunks_exact(64){let mut w=[0u32;64];for(i,b)in chunk.chunks_exact(4).enumerate(){w[i]=u32::from_be_bytes(b.try_into().unwrap());}for i in 16..64{let s0=w[i-15].rotate_right(7)^w[i-15].rotate_right(18)^(w[i-15]>>3);let s1=w[i-2].rotate_right(17)^w[i-2].rotate_right(19)^(w[i-2]>>10);w[i]=w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);}let(mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh)=(h[0],h[1],h[2],h[3],h[4],h[5],h[6],h[7]);for i in 0..64{let s1=e.rotate_right(6)^e.rotate_right(11)^e.rotate_right(25);let ch=(e&f)^(!e&g);let t1=hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);let s0=a.rotate_right(2)^a.rotate_right(13)^a.rotate_right(22);let maj=(a&b)^(a&c)^(b&c);let t2=s0.wrapping_add(maj);hh=g;g=f;f=e;e=d.wrapping_add(t1);d=c;c=b;b=a;a=t1.wrapping_add(t2);}for(i,v)in[a,b,c,d,e,f,g,hh].iter().enumerate(){h[i]=h[i].wrapping_add(*v);}}
    let mut out=String::new();for value in h{write!(out,"{value:08x}").unwrap();}out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    fn request(nodes:usize,policy:Policy,capacities:&[f64])->Request{Request{nodes,devices:capacities.iter().map(|v|vec![*v]).collect(),policy,reserve:0.2,layout:None,repair_headroom:0,metadata_voters:None}}
    fn python(request:&Request)->Vec<u8>{let root=Path::new(env!("CARGO_MANIFEST_DIR"));let planner=root.join("../../hfs_plan.py");let tests=root.join("../../../tests/test_hfs_plan.py");verify_blob(&planner,PLANNER_SHA256).unwrap();verify_blob(&tests,PLANNER_TEST_SHA256).unwrap();let capacities=request.devices.iter().map(|node|node.iter().map(|v|v.to_string()).collect::<Vec<_>>().join("+")).collect::<Vec<_>>().join(",");let mut command=Command::new("python3");command.env("PYTHONDONTWRITEBYTECODE","1").env("LC_ALL","C").env("TZ","UTC").env("SOURCE_DATE_EPOCH","0").arg(planner).arg("--nodes").arg(request.nodes.to_string()).arg("--node-tb").arg(capacities).arg("--policy").arg(request.policy.name()).arg("--reserve").arg(request.reserve.to_string()).arg("--repair-headroom").arg(request.repair_headroom.to_string()).arg("--json");if let Some((k,m))=request.layout{command.arg("--layout").arg(format!("{k}+{m}"));}if let Some(v)=request.metadata_voters{command.arg("--metadata-voters").arg(v.to_string());}let output=command.output().unwrap();assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));output.stdout}
    #[test] fn sha_vectors(){assert_eq!(sha256_hex(b""),"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");assert_eq!(sha256_hex(b"abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}
    #[test] fn exhaustive_community_geometry(){for n in 2..=4{for p in [Policy::Raid5,Policy::Raid6]{for h in 0..=2{let expected=match(n,p,h){(2,Policy::Raid5,0)=>Some((1,1)),(3,Policy::Raid5,0)=>Some((2,1)),(3,Policy::Raid5,1)=>Some((1,1)),(3,Policy::Raid6,0)=>Some((1,2)),(4,Policy::Raid5,0)=>Some((3,1)),(4,Policy::Raid5,1)=>Some((2,1)),(4,Policy::Raid6,0)=>Some((2,2)),(4,Policy::Raid6,1)=>Some((1,2)),_=>None};assert_eq!(geometry(n,p,h).ok(),expected,"nodes={n} policy={} headroom={h}",p.name());if let Some((k,m))=expected{let r=Request{repair_headroom:h,..request(n,p,&vec![1.0;n])};let plan=calculate(&r).unwrap();assert_eq!((plan.k,plan.m),(k,m));assert!(compare_python(&plan,&r,&python(&r)).is_ok());let out=canonical_output(Some(&plan),Some(p),true,true,None);assert!(out.contains("\"calculation_only\": false"));assert!(out.contains("\"runtime_validated\": true"));}}}}}
    #[test] fn exhaustive_explicit_community_layouts(){for n in 2..=4{for p in [Policy::Raid5,Policy::Raid6]{let m=p.parity();for k in 1..=4{for h in 0..=2{let valid=k+m+h<=n&&h<=m;if !valid{continue;}for voters in if n==2{vec![2,3]}else{vec![3]}{let r=Request{nodes:n,devices:(0..n).map(|i|vec![0.5+i as f64,1.0+(n-i)as f64]).collect(),policy:p,reserve:if h==0{0.0}else{0.37},layout:Some((k,m)),repair_headroom:h,metadata_voters:Some(voters)};let plan=calculate(&r).unwrap();assert_eq!((plan.k,plan.m),(k,m));assert!(compare_python(&plan,&r,&python(&r)).is_ok(),"nodes={n} policy={} k={k} headroom={h} voters={voters}",p.name());assert!(canonical_output(Some(&plan),Some(p),true,true,None).contains("\"runtime_validated\": true"));}}}}}}
    #[test] fn exhaustive_community_differential_grid(){for n in 2..=4{let cases=1usize<<n;for mask in 0..cases{let capacities:Vec<f64>=(0..n).map(|i|if mask&(1<<i)==0{0.25}else{4.0}).collect();for p in [Policy::Raid5,Policy::Raid6]{for h in 0..=2{let mut r=request(n,p,&capacities);r.repair_headroom=h;if let Ok(plan)=calculate(&r){assert!(compare_python(&plan,&r,&python(&r)).is_ok(),"nodes={n} policy={} headroom={h} mask={mask}",p.name());}}}}}}
    #[test] fn adversarial_multi_device_differentials(){let cases=[Request{nodes:3,devices:vec![vec![1e-9,1e9],vec![0.25],vec![2.0,2.0]],policy:Policy::Raid5,reserve:0.2,layout:None,repair_headroom:0,metadata_voters:None},Request{nodes:4,devices:vec![vec![1.0],vec![1.0,1.0],vec![1e-8,8.0],vec![1000.0]],policy:Policy::Raid6,reserve:0.1,layout:None,repair_headroom:0,metadata_voters:None}];for r in cases{let plan=calculate(&r).unwrap();assert!(compare_python(&plan,&r,&python(&r)).is_ok());}}
    #[test] fn adversarial_waterfill_matches_feasibility(){let sets=[vec![1e-12,1e12],vec![0.1,0.1,10.0],vec![1.0,2.0,3.0,1000.0],vec![f64::MIN_POSITIVE,1.0,2.0]];for c in sets{for w in 1..=c.len(){let got=max_shard_volume(&c,w).unwrap();let supplied=sum(c.iter().map(|v|v.min(got)));assert!(supplied+1e-9*got.max(1.0)>=got*w as f64);assert!(got.is_finite()&&got>=0.0);}}}
    #[test] fn five_and_above_are_calculation_only(){for n in (5..=512).chain([1000]){for p in [Policy::Raid5,Policy::Raid6]{if let Ok(plan)=calculate(&request(n,p,&vec![1.0;n])){let out=canonical_output(Some(&plan),Some(p),true,true,None);assert!(out.contains("\"calculation_only\": true"));assert!(out.contains("\"runtime_validated\": false"));}}}}
    #[test] fn output_never_authorizes_actions(){let plan=calculate(&request(4,Policy::Raid5,&[1.,2.,3.,8.])).unwrap();for out in [canonical_output(Some(&plan),Some(Policy::Raid5),true,true,None),canonical_output(Some(&plan),Some(Policy::Raid5),true,false,Some("differential_invalid")),canonical_output(None,None,false,false,Some("invalid_input"))]{let auth=out.split("\"authorizations\"").nth(1).unwrap();assert!(!auth.contains("true"));assert!(auth.contains("\"device_formatting\": false"));assert!(auth.contains("\"ha\": false"));assert!(auth.contains("\"membership\": false"));assert!(auth.contains("\"placement\": false"));assert!(auth.contains("\"repair\": false"));assert!(auth.contains("\"runtime_support\": false"));assert!(auth.contains("\"service\": false"));}}
    #[test] fn malformed_json_is_rejected(){let r=request(2,Policy::Raid5,&[1.,1.]);let plan=calculate(&r).unwrap();for bad in [b"{}{}".as_slice(),b"{\"nodes\":2,\"nodes\":2}",b"{\"nodes\":2,\"\\u006eodes\":2}",b"{\"nodes\":NaN}",b"[]",b"\x0b{}"]{assert!(compare_python(&plan,&r,bad).is_err());}let oversized=vec![b' ';MAX_DIFFERENTIAL_BYTES as usize+1];assert!(compare_python(&plan,&r,&oversized).is_err());let out=canonical_output(Some(&plan),Some(Policy::Raid5),true,false,Some("differential_invalid"));assert!(out.contains("\"runtime_validated\": false"));assert!(out.contains("\"calculation_only\": true"));}
    #[test] fn semantically_mutated_differential_is_rejected(){let r=request(2,Policy::Raid5,&[1.,1.]);let plan=calculate(&r).unwrap();let valid=String::from_utf8(python(&r)).unwrap();assert!(compare_python(&plan,&r,valid.as_bytes()).is_ok());let caveat=valid.replace("Metadata voter tolerance is count-only until independent voter placement is certified.","Metadata voter placement is certified.");assert_ne!(caveat,valid);assert!(compare_python(&plan,&r,caveat.as_bytes()).is_err());let numeric=valid.replace("\"raw_tb\": 2.0","\"raw_tb\": 2.0000000001");assert_ne!(numeric,valid);assert!(compare_python(&plan,&r,numeric.as_bytes()).is_err());}
    #[test] fn frozen_python_blobs_are_exact(){let root=Path::new(env!("CARGO_MANIFEST_DIR"));assert!(verify_blob(&root.join("../../hfs_plan.py"),PLANNER_SHA256).is_ok());assert!(verify_blob(&root.join("../../../tests/test_hfs_plan.py"),PLANNER_TEST_SHA256).is_ok());}
}
