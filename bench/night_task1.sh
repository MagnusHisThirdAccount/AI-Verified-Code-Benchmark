#!/bin/bash
# Scheduled Task 1 (02:00): 4-5 Upstream-Tasks aus Tobias' Repo schneiden
cd /home/boehne/Schreibtisch/Masterprojekt/bench || exit 1
PY=.venv/bin/python
log() { echo "[$(date +%F\ %H:%M:%S)] $*" >> logs/night_runner.log; }

# Guard: kein Parallelbetrieb mit Task 2
if pgrep -f 'ai_task_gen' > /dev/null; then
  log "TASK 1: Task-2-Generator laeuft noch — Abbruch (kein Parallelbetrieb)"
  exit 0
fi

log "=== TASK 1 start: Upstream-Slicing"
declare -A CAND=(
  [hashmap_clear]="hashmap Clear hash_maps.ads"
  [hashmap_size]="hashmap Size hash_maps.ads"
  [hashmap_remove]="hashmap Remove hash_maps.ads"
  [hashmap_include]="hashmap Include hash_maps.ads"
  [json_new_null]="json New_Null spark-json-documents.ads"
  [json_value_text]="json Value_Text spark-json-documents.ads"
)
DONE=0
for tid in hashmap_clear hashmap_size hashmap_remove hashmap_include json_new_null json_value_text; do
  if [ $DONE -ge 5 ]; then break; fi
  [ -d "tasks/$tid" ] && { log "  $tid existiert schon — skip"; continue; }
  read proj sub spec <<< "${CAND[$tid]}"
  log "  slicing $tid"
  timeout 3000 $PY -m bench.cli slice-task \
      --project "$proj" --subprogram "$sub" --spec-file "$spec" \
      --task-id "$tid" >> logs/night_task1.log 2>&1
  rc=$?
  if [ $rc -eq 0 ] && [ -d "tasks/$tid" ]; then
    # SPARKlib-Whitelist nachziehen falls Closure sie braucht (M7-Muster)
    if grep -q 'Spark.Containers' "tasks/$tid/files"/*.ads 2>/dev/null \
       && ! ls "tasks/$tid/files"/sparklib.gpr >/dev/null 2>&1; then
      cp tasks/_removed/hashmap_pool_get/files/sparklib.gpr "tasks/$tid/files/"
      TGPR=$(ls "tasks/$tid/files"/*.gpr | grep -v sparklib | head -1)
      sed -i '0,/^is$/s//with "sparklib";\n\nis/' "$TGPR"
      log "  $tid: SPARKlib-Whitelist injiziert"
    fi
    timeout 3000 $PY -m bench.cli verify-tasks --pattern "$tid" \
      >> logs/night_task1.log 2>&1
    if [ $? -eq 0 ]; then
      log "  $tid APPROVED"
      DONE=$((DONE+1))
    else
      log "  $tid CI fehlgeschlagen — nach _removed/"
      mv "tasks/$tid" "tasks/_removed/night_${tid}_ci_fail"
    fi
  else
    log "  $tid Slicing fehlgeschlagen (rc=$rc)"
    rm -rf "tasks/$tid"
  fi
done
log "=== TASK 1 fertig: $DONE/5 Upstream-Tasks"
