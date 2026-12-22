#!/bin/bash
# Scheduled Task 2 (05:00): 10 KI-generierte mittel/schwere Tasks
cd /home/boehne/Schreibtisch/Masterprojekt/bench || exit 1
log() { echo "[$(date +%F\ %H:%M:%S)] $*" >> logs/night_runner.log; }

# Guard: kein Parallelbetrieb mit Task 1
if pgrep -f 'slice-task|bench.cli' > /dev/null; then
  log "TASK 2: Task-1-Slicing laeuft noch — kurz warten"
  for i in $(seq 1 60); do
    pgrep -f 'slice-task' > /dev/null || break
    sleep 60
  done
fi

log "=== TASK 2 start: KI-Generierung (10 Tasks)"
.venv/bin/python bench/tasks/ai_task_gen.py 10 3 >> logs/night_task2.log 2>&1
log "=== TASK 2 fertig"
