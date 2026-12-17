"""Native policy/memory oracles; ARM execution is an explicit separate verifier."""
from pathlib import Path
import json,shutil,subprocess,tempfile,unittest
BASE=Path(__file__).resolve().parents[1]
class TaskMemoryTests(unittest.TestCase):
    def compile_run(self,name,sources):
        compiler=shutil.which('cc');self.assertIsNotNone(compiler)
        with tempfile.TemporaryDirectory(prefix='m1-task-memory-') as tmp:
            exe=Path(tmp)/name
            subprocess.run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-pedantic','-O1','-I',str(BASE/'firmware/include'),
                            *[str(BASE/'firmware/src'/s) for s in sources],str(BASE/'tests'/name),'-o',str(exe)],check=True)
            return json.loads(subprocess.check_output([str(exe)],text=True))
    def test_heap_live_payload_and_corruption_oracles(self):
        d=self.compile_run('heap_host.c',['heap.c'])
        self.assertEqual(d['random_sequence']['steps'],30000)
        self.assertTrue(d['random_sequence']['coalesced_to_one_block'])
        self.assertGreaterEqual(d['metadata_corruption']['single_byte_cases'],48)
    def test_task_lifecycle_against_independent_model(self):
        d=self.compile_run('task_core_host.c',['heap.c','task_core.c','task_context.c','ready_queue.c'])
        self.assertEqual(d['random_task_model']['steps'],12000)
        self.assertTrue(d['edges']['external_heap_ownership'])
if __name__=='__main__':unittest.main()
