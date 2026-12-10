"""Add chapter-aligned narration to the actual screen capture."""
import json
from pathlib import Path
import subprocess
import sys

screen=Path(sys.argv[1])
out=Path(sys.argv[2])
chapters=json.loads((out/"chapters.json").read_text())
inputs=["-i",str(screen)]
mix=[]
for i,c in enumerate(chapters,1):
    words=screen.parent/f"chapter-{i}.txt"
    words.write_text(c["voice"])
    inputs.extend(["-f","lavfi","-i",f"flite=textfile={words}:voice=slt"])
    mix.append(f"[{i}:a]adelay={int((c['offset']+2)*1000)}:all=1[a{i}]")
labels="".join(f"[a{i}]" for i in range(1,len(chapters)+1))
mix.append(f"{labels}amix=inputs={len(chapters)}:normalize=0,apad[track]")
video=out/"Cehgate-v0.6.0-demo.mp4"
subprocess.run(["ffmpeg","-y","-loglevel","error",*inputs,"-filter_complex",";".join(mix),"-map","0:v","-map","[track]","-c:v","libx264","-preset","veryfast","-crf","20","-c:a","aac","-b:a","96k","-shortest","-movflags","+faststart",str(video)],check=True)
duration=float(subprocess.check_output(["ffprobe","-v","error","-show_entries","format=duration","-of","csv=p=0",str(video)]))
assert 300<=duration<=480, duration
print(f"Verified narrated screen recording: {duration:.1f} seconds")
