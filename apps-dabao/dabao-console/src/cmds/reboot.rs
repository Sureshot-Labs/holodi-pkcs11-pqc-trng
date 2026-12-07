use String;

use crate::{CommonEnv, ShellCmdApi};

/// `reboot [cpu]`: resets the whole SoC, or only the CPU, through the `susres` server. The board
/// comes back in boot1, exactly as after a power cycle, so a host can restart it without a replug.
#[derive(Debug)]
pub struct Reboot {}

impl<'a> ShellCmdApi<'a> for Reboot {
    cmd_api!(reboot);

    fn process(&mut self, args: String, env: &mut CommonEnv) -> Result<Option<String>, xous::Error> {
        let whole_soc = match args.trim() {
            "" | "soc" => true,
            "cpu" => false,
            _ => return Ok(Some(String::from("reboot [soc|cpu]"))),
        };
        log::info!("REBOOT whole_soc={}", whole_soc);
        // let the log line reach the console before the reset
        env.ticktimer.sleep_ms(100).ok();
        susres::Susres::new_without_hook(&env.xns)?.reboot(whole_soc)?;
        Ok(None)
    }
}
