"""Native IPC protocol checks and independent randomized timer oracle."""
from pathlib import Path
import json,shutil,subprocess,tempfile,unittest
BASE=Path(__file__).resolve().parents[1]
class IPCTimerTests(unittest.TestCase):
    def compile_run(self,name,sources):
        compiler=shutil.which('cc');self.assertIsNotNone(compiler)
        with tempfile.TemporaryDirectory(prefix='m1-ipc-timer-') as tmp:
            exe=Path(tmp)/name
            subprocess.run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-pedantic','-O1','-I',str(BASE/'firmware/include'),
                            *[str(BASE/'firmware/src'/s) for s in sources],str(BASE/'tests'/name),'-o',str(exe)],check=True)
            return json.loads(subprocess.check_output([str(exe)],text=True))
    def test_ipc_protocol_and_wait_lifetime(self):
        d=self.compile_run('ipc_host.c',['heap.c','task_core.c','task_context.c','ready_queue.c','timer.c','ipc.c'])
        self.assertGreater(d['protocol_assertions'],300)
        self.assertTrue(d['semaphore_head_cleanup'])
        self.assertTrue(d['continuation_frame_preserved'])
    def test_timer_randomized_fifo_oracle(self):
        d=self.compile_run('timer_host.c',['timer.c'])
        self.assertEqual(d['random_operations'],12000)
        self.assertTrue(d['wrap64'])
        self.assertTrue(d['periodic_rearm_and_neighbor_cancel'])
if __name__=='__main__':unittest.main()
