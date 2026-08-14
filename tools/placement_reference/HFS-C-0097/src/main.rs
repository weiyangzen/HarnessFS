use hfs_planner_reference::{calculate, canonical_output, compare_python, verify_blob, Policy, Request, MAX_DIFFERENTIAL_BYTES, PLANNER_SHA256, PLANNER_TEST_SHA256};
use std::env;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

struct Cli { request:Request, planner:PathBuf, planner_tests:PathBuf, differential:Option<PathBuf> }

fn value(args:&[String],at:&mut usize)->Result<String,&'static str>{*at+=1;args.get(*at).cloned().ok_or("missing_option_value")}
fn positive(text:&str)->Result<f64,&'static str>{let v=text.parse::<f64>().map_err(|_|"invalid_number")?;if v.is_finite()&&v>0.0{Ok(v)}else{Err("invalid_number")}}
fn devices(text:&str)->Result<Vec<Vec<f64>>,&'static str>{let result:Result<Vec<_>,_>=text.split(',').map(|node|node.split('+').map(positive).collect::<Result<Vec<_>,_>>()).collect();let result=result?;if result.iter().any(Vec::is_empty){Err("invalid_devices")}else{Ok(result)}}
fn layout(text:&str)->Result<(usize,usize),&'static str>{let (a,b)=text.split_once('+').ok_or("invalid_layout")?;Ok((a.parse().map_err(|_|"invalid_layout")?,b.parse().map_err(|_|"invalid_layout")?))}

fn read_limited(path:&PathBuf)->Result<Vec<u8>,()> {let file=File::open(path).map_err(|_|())?;let mut bytes=Vec::new();file.take(MAX_DIFFERENTIAL_BYTES+1).read_to_end(&mut bytes).map_err(|_|())?;if bytes.len() as u64>MAX_DIFFERENTIAL_BYTES{Err(())}else{Ok(bytes)}}

fn parse(args:&[String])->Result<Cli,&'static str>{
    let mut nodes=None;let mut raw=None;let mut node_tb=None;let mut per_node=None;let mut policy=Policy::Raid6;let mut reserve=0.2;let mut fixed=None;let mut headroom=0;let mut voters=None;let root=PathBuf::from(env!("CARGO_MANIFEST_DIR"));let mut planner=root.join("../../hfs_plan.py");let mut planner_tests=root.join("../../../tests/test_hfs_plan.py");let mut differential=None;let mut at=0;
    while at<args.len(){match args[at].as_str(){"--nodes"=>nodes=Some(value(args,&mut at)?.parse().map_err(|_|"invalid_nodes")?),"--raw-tb"=>raw=Some(positive(&value(args,&mut at)?)?),"--node-tb"=>node_tb=Some(devices(&value(args,&mut at)?)?),"--per-node-tb"=>per_node=Some(positive(&value(args,&mut at)?)?),"--policy"=>policy=Policy::parse(&value(args,&mut at)?)?,"--reserve"=>reserve=value(args,&mut at)?.parse().map_err(|_|"invalid_reserve")?,"--layout"=>fixed=Some(layout(&value(args,&mut at)?)?),"--repair-headroom"=>headroom=value(args,&mut at)?.parse().map_err(|_|"invalid_repair_headroom")?,"--metadata-voters"=>voters=Some(value(args,&mut at)?.parse().map_err(|_|"invalid_metadata_voters")?),"--planner"=>planner=PathBuf::from(value(args,&mut at)?),"--planner-tests"=>planner_tests=PathBuf::from(value(args,&mut at)?),"--differential-json"=>differential=Some(PathBuf::from(value(args,&mut at)?)),_=>return Err("unknown_option")}at+=1;}
    let nodes=nodes.ok_or("missing_nodes")?;if usize::from(raw.is_some())+usize::from(node_tb.is_some())+usize::from(per_node.is_some())!=1{return Err("capacity_source_required");}
    let devices=if let Some(v)=node_tb{v}else{let each=match per_node{Some(v)=>v,None=>raw.unwrap()/nodes as f64};vec![vec![each];nodes]};
    Ok(Cli{request:Request{nodes,devices,policy,reserve,layout:fixed,repair_headroom:headroom,metadata_voters:voters},planner,planner_tests,differential})
}

fn python_json(cli:&Cli)->Result<Vec<u8>,()>{
    if let Some(path)=&cli.differential{return read_limited(path);}
    let node_text=cli.request.devices.iter().map(|node|node.iter().map(|v|v.to_string()).collect::<Vec<_>>().join("+")).collect::<Vec<_>>().join(",");
    let mut command=Command::new("python3");command.env("PYTHONDONTWRITEBYTECODE","1").env("LC_ALL","C").env("TZ","UTC").env("SOURCE_DATE_EPOCH","0").arg(&cli.planner).arg("--nodes").arg(cli.request.nodes.to_string()).arg("--node-tb").arg(node_text).arg("--policy").arg(cli.request.policy.name()).arg("--reserve").arg(cli.request.reserve.to_string()).arg("--repair-headroom").arg(cli.request.repair_headroom.to_string()).arg("--json");
    if let Some((k,m))=cli.request.layout{command.arg("--layout").arg(format!("{k}+{m}"));}if let Some(v)=cli.request.metadata_voters{command.arg("--metadata-voters").arg(v.to_string());}
    let output=command.output().map_err(|_|())?;if output.status.success()&&output.stdout.len() as u64<=MAX_DIFFERENTIAL_BYTES{Ok(output.stdout)}else{Err(())}
}

fn main()->ExitCode{
    let args:Vec<String>=env::args().skip(1).collect();let cli=match parse(&args){Ok(v)=>v,Err(reason)=>{print!("{}",canonical_output(None,None,false,false,Some(reason)));return ExitCode::from(2)}};
    let reference=match calculate(&cli.request){Ok(v)=>v,Err(reason)=>{print!("{}",canonical_output(None,Some(cli.request.policy),false,false,Some(reason)));return ExitCode::from(2)}};
    let blobs=verify_blob(&cli.planner,PLANNER_SHA256).is_ok()&&verify_blob(&cli.planner_tests,PLANNER_TEST_SHA256).is_ok();if !blobs{print!("{}",canonical_output(Some(&reference),Some(cli.request.policy),false,false,Some("frozen_blob_mismatch")));return ExitCode::from(2);}
    let differential=python_json(&cli).is_ok_and(|bytes|compare_python(&reference,&cli.request,&bytes).is_ok());print!("{}",canonical_output(Some(&reference),Some(cli.request.policy),true,differential,if differential{None}else{Some("differential_invalid")}));if differential{ExitCode::SUCCESS}else{ExitCode::from(2)}
}
