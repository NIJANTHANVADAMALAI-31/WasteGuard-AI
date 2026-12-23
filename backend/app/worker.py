from pathlib import Path
from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / '.env')
"""Single-process PostgreSQL job worker for CSV parsing."""
import csv, hashlib, json, os, time
from datetime import datetime
from pathlib import Path
from sqlalchemy import create_engine, text

engine=create_engine(os.getenv('DATABASE_URL','postgresql+psycopg://wasteguard:wasteguard_dev_only@127.0.0.1:5432/wasteguard'),pool_pre_ping=True)
ROOT=Path(__file__).resolve().parents[1]
STORAGE=Path(os.getenv('WASTEGUARD_STORAGE',str(ROOT/'private_storage')))
XRF_ELEMENTS={'Pb','Cd','Cr','Hg','As','Ni','Cu','Zn','Se','Ba','Ag','Mn','Sb','Co','Mo','Tl','V'}

def process(conn,job):
    payload=job['payload']; report=conn.execute(text('SELECT * FROM uploaded_csv_reports WHERE id=:id'),{'id':payload['report_id']}).mappings().first()
    if not report: raise ValueError('REPORT_NOT_FOUND')
    f=conn.execute(text('SELECT * FROM files WHERE id=:id'),{'id':report['file_id']}).mappings().first(); path=STORAGE/f['object_key']
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=report['sha256']: raise ValueError('CHECKSUM_MISMATCH')
    with path.open(encoding='utf-8-sig',newline='') as fp: data=list(csv.DictReader(fp))
    errors=[]; valid=[]; seen=set()
    samples={x['sample_ref']:x['id'] for x in conn.execute(text('SELECT id,sample_ref FROM samples WHERE inspection_id=:i'),{'i':report['inspection_id']}).mappings()}
    for rownum,row in enumerate(data,start=2):
        def err(col,code): errors.append({'row':rownum,'column':col,'code':code})
        ref=row.get('sample_ref','').strip(); rid=row.get('reading_id','').strip(); sample=samples.get(ref)
        if not sample: err('sample_ref','UNKNOWN_SAMPLE'); continue
        if not rid: err('reading_id','REQUIRED'); continue
        if rid in seen: err('reading_id','DUPLICATE_READING_ID'); continue
        seen.add(rid)
        try: measured=datetime.fromisoformat(row.get('measured_at','').strip())
        except Exception: err('measured_at','INVALID_DATETIME'); continue
        instrument=report['instrument_type']
        if row.get('instrument_type') and row['instrument_type']!=instrument: err('instrument_type','MISMATCH'); continue
        if instrument=='XRF':
            analyte=row.get('element','').strip(); unit=row.get('unit','').strip(); value=row.get('concentration','').strip()
            if analyte not in XRF_ELEMENTS: err('element','UNKNOWN_ELEMENT'); continue
            if unit!='mg/kg': err('unit','INVALID_UNIT'); continue
            try: num=float(value) if value else None
            except ValueError: err('concentration','NOT_NUMERIC'); continue
            if num is not None and num<0: err('concentration','NEGATIVE_VALUE'); continue
            def number(k):
                try:return float(row[k]) if row.get(k,'').strip() else None
                except:return None
            valid.append((sample,rid,measured,analyte,num,unit,number('error_2sigma'),number('lod'),None,row.get('quality_flag','')))
        else:
            analyte=row.get('compound_name','').strip(); score=row.get('match_score','').strip()
            try: sc=float(score)
            except ValueError: err('match_score','NOT_NUMERIC'); continue
            if not analyte: err('compound_name','REQUIRED'); continue
            if not 0<=sc<=1: err('match_score','OUT_OF_RANGE'); continue
            valid.append((sample,rid,measured,analyte,None,None,None,None,sc,row.get('quality_flag','')))
    if errors:
        conn.execute(text("UPDATE uploaded_csv_reports SET status='REJECTED',errors=CAST(:e AS jsonb) WHERE id=:id"),{'e':json.dumps(errors),'id':report['id']}); return
    for sample,rid,measured,analyte,value,unit,err2,lod,score,flag in valid:
        conn.execute(text('INSERT INTO processed_screening_data(report_id,sample_id,processing_version,parser_version,reading_id,measured_at,analyte,value,unit,error_2sigma,lod,match_score,quality_flag) VALUES(:r,:s,1,:p,:rid,:dt,:a,:v,:u,:e,:l,:m,:q) ON CONFLICT DO NOTHING'),{'r':report['id'],'s':sample,'p':'wasteguard-csv-1.0','rid':rid,'dt':measured,'a':analyte,'v':value,'u':unit,'e':err2,'l':lod,'m':score,'q':flag})
    conn.execute(text("UPDATE uploaded_csv_reports SET status='PROCESSED',errors='[]'::jsonb WHERE id=:id"),{'id':report['id']})

def process_ocr(conn,job):
    from PIL import Image, ExifTags
    import pytesseract
    photo=conn.execute(text('SELECT p.*,f.object_key FROM uploaded_photos p JOIN files f ON f.id=p.file_id WHERE p.id=:id'),{'id':job['payload']['photo_id']}).mappings().first()
    if not photo: raise ValueError('PHOTO_NOT_FOUND')
    path=STORAGE/photo['object_key']; suffix=path.suffix.lower()
    if suffix not in ('.jpg','.jpeg','.png'): raise ValueError('OCR_IMAGE_ONLY_PDF_REQUIRES_SEPARATE_CONVERSION')
    with Image.open(path) as im:
        extracted=pytesseract.image_to_string(im)
        exif=im.getexif(); exif_time=None; exif_lat=None; exif_lon=None
        for key,value in exif.items():
            if ExifTags.TAGS.get(key)=='DateTimeOriginal':
                try: exif_time=datetime.strptime(value,'%Y:%m:%d %H:%M:%S')
                except Exception: pass
        conn.execute(text("INSERT INTO ocr_extractions(photo_id,engine_version,ocr_text,exif_time,exif_lat,exif_lon,status) VALUES(:p,:v,:t,:dt,:lat,:lon,'COMPLETED')"),{'p':photo['id'],'v':'tesseract-runtime','t':extracted,'dt':exif_time,'lat':exif_lat,'lon':exif_lon})

def main():
    print('WasteGuard job worker started. Ctrl+C to stop.')
    while True:
        try:
            with engine.begin() as c:
                job=c.execute(text("SELECT id,type,payload FROM jobs WHERE status='QUEUED' AND run_after<=now() ORDER BY run_after,id FOR UPDATE SKIP LOCKED LIMIT 1")).mappings().first()
                if job:
                    c.execute(text("UPDATE jobs SET status='RUNNING',attempts=attempts+1 WHERE id=:id"),{'id':job['id']})
                    try:
                        if job['type']=='PARSE_CSV': process(c,job)
                        elif job['type']=='OCR_EVIDENCE': process_ocr(c,job)
                        else: raise ValueError('UNKNOWN_JOB_TYPE')
                        c.execute(text("UPDATE jobs SET status='DONE',error=NULL WHERE id=:id"),{'id':job['id']})
                    except Exception as ex:
                        c.execute(text("UPDATE jobs SET status='FAILED',error=:e WHERE id=:id"),{'e':str(ex)[:500],'id':job['id']})
            time.sleep(1 if job else 2)
        except KeyboardInterrupt: break
        except Exception as ex: print('Worker loop error:',ex); time.sleep(3)
if __name__=='__main__': main()
