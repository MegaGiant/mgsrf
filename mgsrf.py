import json
import struct
from pathlib import Path
import sys
import os
import wave
import math

os.chdir(Path(__file__).parent)

samplerate=22050

srfdata=[]

def getpath(path):
    return Path(path).expanduser().resolve()
if len(sys.argv)>2: pathtosrf=getpath(str(sys.argv[2]))
else: pathtosrf=getpath("hDA.srf")
srffilename=pathtosrf.name
if len(sys.argv)>1: mode=str(sys.argv[1])
else: mode="pack"

if pathtosrf.exists():
    srf = bytearray(open(pathtosrf, "rb").read())
else:
    srf = bytearray()

jsonf = {}

def rb(offset, size): #readbytes
    chunk = srf[offset:offset + size]
    return chunk

def bt(type, chunk): #convert bytes to a format
    if type=="little32": return struct.unpack("<I", chunk)[0] # little endian uint32
    elif type=="big32": return struct.unpack(">I", chunk)[0] # big endian uint32
    elif type=="uint16": return struct.unpack("<H", chunk)[0] # uint16
    elif type=="uint8": return struct.unpack("<B", chunk)[0] # uint8
    elif type=="big16": return struct.unpack(">H", chunk)[0] # big endian uint16
    elif type=="macroman": return chunk.decode("mac_roman") # mac roman encoded text
    elif type=="binary": return ''.join(f'{b:08b}' for b in chunk) # shit is getting complicated, binary bits as a string

def enc(type, chunk): #encode a format to bytes
    if type=="little32": return struct.pack("<I", chunk) # little endian uint32
    elif type=="big32": return struct.pack(">I", chunk) # big endian uint32
    elif type=="uint16": return struct.pack("<H", chunk) # uint16 little endian
    elif type=="uint8": return struct.pack("<B", chunk) # uint8 little endian
    elif type=="big16": return struct.pack(">H", chunk) # uint16 big endian
    elif type=="macroman": return chunk.encode("mac_roman") # mac roman encoded text
    elif type=="binary": return int(chunk, 2).to_bytes(len(chunk) // 8, "big") # had to steal this line of code as well 

def savejson(jsonname):
    global jsonf
    makedir(jsonname)
    with open(getpath(jsonname), "w", encoding="utf-8") as f:
        json.dump(jsonf, f, indent=4, ensure_ascii=False)
    
def readjson(jsonname):
    global jsonf
    with open(getpath(jsonname), "r", encoding="utf-8") as f:
        jsonf = json.load(f)
    return jsonf

def writebytes(offset, content):
    global srf
    srf[offset:offset + len(content)] = content

def shiftbytes(offset, content):
    global srf
    srf = srf[:offset] + content + srf[offset:]

def savesrf(filename):
    global srf
    makedir(filename)
    getpath(filename).write_bytes(srf)

def errorexit(error): #why does this exist??? like bro what was i thinking?????
    #input(str(error)+" - press enter to quit")
    print(error)
    sys.exit()

def makedir(path):
    p = Path(path)

    if p.suffix:
        p.parent.mkdir(parents=True, exist_ok=True)
    else:
        p.mkdir(parents=True, exist_ok=True)

def appenddata(filename, id, data):
    srfdata.append({
        "filename": filename,
        "id": int(id),
        "data": bytearray(data)
    })

# my code here!!!

def btrb(type, offset, size):
    value = bt(type, rb(offset, size))
    global c
    if offset==c: c+=size
    return value

c2=0

def btrb2(type, offset, size):
    value = bt(type, rb(offset, size))
    global c2
    if offset==c2: c2+=size
    return value



def extract_str():
    global id
    global offset
    global size
    value = bt("macroman", rb(offset, size))
    if value[-1]==u"\u0000":
        value = value[0:len(value)-1]
    print(value)
    jsonf.setdefault("STR ", {})[str(id)]=value

def extract_unknown():
    global id
    global offset
    global size
    global filename
    print("Unknown data blob, saving as raw")
    print("filename:", repr(filename))
    makedir(f"SRF/{srffilename}/{filename}-unknown")
    with open(getpath(f"SRF/{srffilename}/{filename}-unknown/{id}.raw"), "wb") as f:
        f.write(rb(offset, size-1))

def extract_strl():
    global id
    global offset
    global size
    global filename
    value1 = rb(offset,size)
    value2 = value1.split(b"\0")
    value3=[]
    for i in value2:
        if i!=b"":
            value3.append(bt("macroman",i))
    print(value3)
    jsonf.setdefault(str(filename), {})[str(id)]=value3

def extract_strhash():
    global id
    global offset
    global size
    final=[]
    sections=bt("big32",rb(offset,4))
    c2=4
    for i in range(0, sections, 1):
        sectionsize=bt("uint8",rb(offset+c2,1))
        print(sectionsize)
        final.append(bt("macroman",rb(offset+c2+1,sectionsize)))
        c2+=1+sectionsize
    print(f"Sections: {sections}; {final}")
    jsonf.setdefault("STR#",{})[str(id)]=final

def extract_anshash():
    global id
    global offset
    global size
    items=bt("big32",rb(offset,4))
    final=[]
    c2=4
    for i in range(0,items,1):
        final.append(bt("uint8",rb(offset+c2,1)))
        c2+=1
    jsonf.setdefault("ANS#",{})[str(id)]=final

def extract_used():
    global id
    global offset
    global size
    c2=0
    final=[]
    while(rb(offset+c2,4)!=bytearray(b"\x00\x00\x00\x00") and c2<=size):
        print(bt("macroman",rb(offset+c2,4)), rb(offset+c2,4)[3])
        if rb(offset+c2,4)[3]==0:
            final.append(bt("macroman",rb(offset+c2,4)[:3]))
            print(bt("macroman",rb(offset+c2,4)[:3]))
        else:
            final.append(bt("macroman",rb(offset+c2,4)))
        c2+=8
    jsonf.setdefault("Used",{})[str(id)]=final
    

def extract_qhdr():
    global id
    global offset
    global size
    global c2
    c2=offset
    final={}
    final["file lenght"]=btrb2("uint16",c2,2)
    final["question id"]=btrb2("macroman",c2,3)
    final["u2"]=btrb2("uint8",c2,1)
    final["u3"]=btrb2("uint8",c2,1)
    final["u4"]=btrb2("uint8",c2,1)
    final["question value"]=btrb2("uint8",c2,1)
    final["question type"]=btrb2("uint8",c2,1)
    final["u5"]=btrb2("uint8",c2,1)
    final["sub-question type"]=btrb2("uint8",c2,1)
    final["u6"]=btrb2("big32",c2,4)
    final["title"]=btrb2("macroman",c2,64).rstrip("\u0000")
    final["file"]=btrb2("macroman",c2,64).rstrip("\u0000")
    print(f"\"{final["title"]}\", {final["file"]}")
    final["u7"]=btrb2("uint16",c2,2)
    final["answer index"]=btrb2("uint8",c2,1)
    c2+=1
    final["flags1"]=btrb2("binary",c2,1)
    final["flags2"]=btrb2("binary",c2,1)
    makedir(f"SRF/{srffilename}/qhdrpadding")
    with open(getpath(f"SRF/{srffilename}/qhdrpadding/{id}.raw"), "wb") as f:
        f.write(rb(c2, size-150)) # 147 without binary
    jsonf.setdefault("qhdr",{})[str(id)]=final

def extract_audio():
    global id
    global offset
    global size
    global filename
    global samplerate

    if rb(offset+40,2)==bytearray([0xFF,0x3C]): typeof="wav"
    elif rb(offset+40,2)==bytearray([0xFE,0x3C]): typeof="aiff"
    else: 
        print(f"NOTE: Audio type for id {id} file {filename} is missing! Extracting as unknown")
        extract_unknown()
        return
    
    samples=bt("big32", rb(offset+42,4))
    bitrate=bt("big16", rb(offset+29,2))
    
    if rb(offset+60,4)==bytearray([0x00,0x00,0x00,0x00]): compression="pcm"
    elif bt("macroman",rb(offset+60,4))=="ima4": compression="ima4"
    else:
        print(f"NOTE: Audio compression for id {id} file {filename} is missing! Extracting as unknown")
        extract_unknown()
        return
    
    sounddata=rb(offset+84,size-84)
    
    if typeof=="wav" and compression=="pcm":
        print(f"wav pcm, sample rate {samplerate}, samples {samples}")
        print('Support for wav pcm is experimental - please do share possible bugs!')
        makedir(f"SRF/{srffilename}/{filename}")
        with wave.open(str(getpath(f"SRF/{srffilename}/{filename}/{id}.wav")), "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(samplerate)
            sounddata = bytearray(sounddata)
            w.writeframes(sounddata)
        with open(getpath(f"SRF/{srffilename}/{filename}/{id}-headers.raw"), "wb") as f:
            f.write(rb(offset,84))
        

    elif typeof=="aiff" and compression=="pcm": 
        print(f"aiff pcm, sample rate {samplerate}, samples {samples}")
        print('Support for wav pcm is experimental - please do share possible bugs! (also you need the SOUNDFILE and NUMPY package for this)')
        try:
            #i am TOO LAZY to remake the aiff shit and all the things, even tho ik that aiff is just aifc without the ima4 shits but i just cannot be fucked to do so god damn
            # ...yes i admit this is ai here but come on!! aiff pcm is so rare to appear in ydkj
            # also have not tested -_-
            import soundfile
            import numpy
            makedir(f"SRF/{srffilename}/{filename}")
            soundfile.write(getpath(f"SRF/{srffilename}/{filename}/{id}.aiff"), numpy.frombuffer(sounddata, dtype=">i2").astype(numpy.int16), samplerate=samplerate, subtype="PCM_16", format="AIFF")
        except Exception as e:
            print(f'Error: {e}')
            extract_unknown()

    elif typeof=="aiff" and compression=="ima4": # this literally makes the aifc file manually, i couldnt bother finding a package for it
        print(f"aifc ima4 adpcm, sample rate {samplerate}, samples {samples}, bitrate {bitrate}")
        final=bytearray()
        # aifc root
        final+=enc("macroman", "FORM")
        final+=enc("big32", 58 + len(sounddata))
        final+=enc("macroman", "AIFC")
        # comm
        final+=enc("macroman", "COMM")
        final+=enc("big32", 30) # lenght of comm data
        # comm data
        final+=enc("big16", 1) # mono
        final+=enc("big32",samples)
        final+=enc("big16", 16) # 16-bit audio
        # motorola i hate you for inventing the 80 bit float
        final+=bytearray([0x40, 0x0D, 0xAC, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]) # hardcoded to 22050 sample rate bc i hate motorola
        final+=enc("macroman", "IMA4")
        final+=bytearray([0x07])
        final+=enc("macroman", "IMA 4:1")
        # ssnd
        final+=enc("macroman", "SSND")
        final+=enc("big32",8+len(sounddata))
        final+=enc("big32", 0)
        final+=enc("big32",0)
        final+=sounddata
        makedir(f"SRF/{srffilename}/{filename}")
        with open(getpath(f"SRF/{srffilename}/{filename}/{id}.aifc"), "wb") as f:
            f.write(final)
        with open(getpath(f"SRF/{srffilename}/{filename}/{id}-headers.raw"), "wb") as f:
            f.write(rb(offset,84))


    else:
        print(f"No suitable extraction format found for id {id} file {filename}! Extracting as unknown")
        extract_unknown()


    


        



def pack_str():
    readjson(f"SRF/{srffilename}/strings.json")
    for id, value in jsonf.get("STR ",{}).items():
        appenddata("STR ",id,enc("macroman",value+u'\u0000'))

def pack_unknown(thing=None):
    global srffilename
    formats = {
        "STR ",
        "STRL",
        "Wrds",
        "STR#",
        "ANS#",
        "qhdr",
        "qhdrpadding",
        "Used",
        "Mtch",
        "Root",
        "Dcoy"
    }
    if thing==1: formats = {} 
    for i in getpath(f"SRF/{srffilename}").iterdir():
        if i.is_dir() and i.name not in formats and "-unknown" in i.name:
            for n in i.iterdir():
                data=bytearray()
                with open(n, "rb") as f:
                    data=bytearray(f.read())

                appenddata(i.name.removesuffix("-unknown"),n.stem,data)

def pack_strl_definitions(): # needed to get the Jack Attack "Root", "Dcoy" and "Mtch", as well as "STRL" and "Wrds", so pack_strl() now needs to be called with a param.
    readjson(f"SRF/{srffilename}/strings.json")
    strl_formats = [
        "STRL",
        "Wrds",
        "Root",
        "Dcoy",
        "Mtch"
    ]
    for j in strl_formats:
        if jsonf.get(j,"no")!="no":
            pack_strl(j)

def pack_strl(strltype="STRL"):
    # readjson(f"SRF/{srffilename}/strings.json")
    for id, table in jsonf.get(strltype,{}).items():
        final=bytearray()
        c2=0
        for i in table:
            if c2!=0: final+=b"\0"
            c2+=1
            final+=enc("macroman",i)
        appenddata(strltype,id,final)

def pack_strhash():
    readjson(f"SRF/{srffilename}/strings.json")
    for id, table in jsonf.get("STR#",{}).items():
        final=bytearray()
        final+=enc("big32",len(table))
        for i in table:
            final+=enc("uint8",len(i))
            final+=enc("macroman",i)
        appenddata("STR#",id,final)

def pack_anshash():
    readjson(f"SRF/{srffilename}/strings.json")
    for id1,table1 in jsonf.get("ANS#",{}).items():
        print(id1,table1)
        final=bytearray()
        final+=enc("big32",len(table1))
        for i in table1:
            final+=enc("uint8",i)
        appenddata("ANS#",id1,final)
        print(srfdata)

def pack_used():
    readjson(f"SRF/{srffilename}/strings.json")
    for id1,table1 in jsonf.get("Used",{}).items():
        final=bytearray()
        for i in table1:
            final+=enc("macroman",i.ljust(4, "\u0000"))
        final+=bytearray(b"\x00\x00\x00\x00")
        final+=enc("big16",len(table1)-1)
        appenddata("Used",id1,final)

def pack_qhdr():
    readjson(f"SRF/{srffilename}/strings.json")
    for id,jsonf2 in jsonf.get("qhdr",{}).items():
        final=bytearray()
        final+=enc("uint16", jsonf2["file lenght"])
        final+=enc("macroman", jsonf2["question id"])
        final+=enc("uint8", jsonf2["u2"])
        final+=enc("uint8", jsonf2["u3"])
        final+=enc("uint8", jsonf2["u4"])
        final+=enc("uint8", jsonf2["question value"])
        final+=enc("uint8", jsonf2["question type"])
        final+=enc("uint8", jsonf2["u5"])
        final+=enc("uint8", jsonf2["sub-question type"])
        final+=enc("big32", jsonf2["u6"])
        if len(jsonf2["title"])<=64: final+=enc("macroman", jsonf2["title"].ljust(64, "\u0000"))
        else: 
            print(f"WARNING: Title for qhdr with id {id} is longer than 64 chars. The title will be shortened.")
            final+=enc("macroman", jsonf2["title"])[:64]
        if len(jsonf2["file"])<=64: final+=enc("macroman", jsonf2["file"].ljust(64, "\u0000"))
        else:
            print(f"WARNING: File for qhdr with id {id} is longer than 64 chars. The file will be shortened.")
            final+=enc("macroman", jsonf2["file"])[:64]
        final+=enc("uint16", jsonf2["u7"])
        final+=enc("uint8", jsonf2["answer index"])
        if not (len(sys.argv)>3 and sys.argv[3]=="--old-extracts") and ("flags1" in jsonf2):
            final+=b'\x00'
            final+=enc("binary", jsonf2["flags1"])
            final+=enc("binary", jsonf2["flags2"])
        with open(getpath(f"SRF/{srffilename}/qhdrpadding/{id}.raw"), "rb") as f:
            final+=bytearray(f.read())
        appenddata("qhdr",id,final)

def pack_audio():
    global srffilename
    global samplerate
    # filename=="snd " or filename[:2]=="Ma" or filename[:2]=="Me" or (filename[0]=="M" and filename[3]=="h")) and filename!="Mtch"
    for i in getpath(f"SRF/{srffilename}").iterdir():
        #if i.is_dir() and ((i.name=="snd" or i.name[:2]=="Ma" or i.name[:2]=="Me" or (i.name[0]=="M" and i.name[3]=="h")) and i.name!="Mtch") and (len(i.name)==3 or len(i.name)==4):
        if i.is_dir() and ((i.name=="snd" or (i.name[0]=="M")) and i.name!="Mtch") and (len(i.name)==3 or len(i.name)==4):
            for n in i.iterdir():
                data=bytearray()
                
                if n.suffix==".aifc":
                    with open(n, "rb") as f:
                        data=bytearray(f.read())
                    with open(n.with_name(n.stem + "-headers.raw"),"rb") as g:
                        audioheaders=bytearray(g.read())
                    final=bytearray()

                    sounddata = data[data.find(b'SSND')+16:]

                    #sounddata=data[66:]
                    # for x in range(0,28,1): final+=bytearray([0x00])
                    # final+=enc("big16",8704) # bitrate?
                    # for x in range(0,10,1): final+=bytearray([0x00])
                    #final+=bytearray([0xFE, 0x3C])
                    final+=audioheaders[:42]
                    #final+=data[22:26]
                    final+=data[data.find(b'COMM')+10:data.find(b'COMM')+14] # actually finding it instead of hardcoding it lmfao
                    # for x in range(0,14,1): final+=bytearray([0x00])
                    #final+=enc("macroman", "ima4")
                    # for x in range(0,4,1): final+=bytearray([0x00])
                    #final+=bytearray([0x00,0x10])
                    # for x in range(0,6,1): final+=bytearray([0x00])
                    #final+=bytearray([0xFF,0xFF])
                    # for x in range(0,4,1): final+=bytearray([0x00])
                    #final+=bytearray([0x00,0x10])
                    final+=audioheaders[46:84]
                    final+=sounddata

                    audioname = i.name
                    if len(i.name) == 3:
                        audioname += "\x20"
                    appenddata(audioname,n.stem,final)

                elif n.suffix==".wav":
                    with open(n.with_name(n.stem + "-headers.raw"),"rb") as g:
                        audioheaders=bytearray(g.read())
                    with wave.open(str(n), "rb") as w:
                        wavpcmframes=w.getnframes()
                        sounddata=w.readframes(wavpcmframes)

                    final=bytearray()
                    final+=audioheaders[:42]
                    final+=enc("big32",wavpcmframes)
                    final+=audioheaders[46:84]
                    final+=sounddata
                    audioname = i.name
                    if len(i.name) == 3:
                        audioname += "\x20"
                    appenddata(audioname,n.stem,final)

                else: pack_unknown()








c=0

if mode=="extract":
    jsonf={}
    print(bt("macroman", rb(0,4)))
    if bt("macroman", rb(0,4))!="srf1": errorexit("Not a valid SRF file (no srf1 header)")
    c+=4
    srfsize=int(bt("big32", rb(c,4)))
    c+=4
    srfheadersize=int(bt("big32", rb(c,4)))
    c+=4



    while(c<srfheadersize+4):
        filename=btrb("macroman",c,4)
        subcount=btrb("big32",c,4)
        startsubfileoffset=c


        while(c<startsubfileoffset+(12*subcount)):
            id=btrb("big32",c,4)
            offset=btrb("big32",c,4)
            size=btrb("big32",c,4)
            print(filename, f" - {id}/{subcount}, Offset: {offset}, Size: {size}")
            # fuck i would use the try/except thingy here but im lazeeee dont blame mee
            if filename=="STR ": extract_str()
            elif filename=="STRL" or filename=="Wrds" or filename=="Dcoy" or filename=="Mtch" or filename=="Root": extract_strl()
            elif filename=="STR#":extract_strhash()
            elif filename=="ANS#":extract_anshash()
            elif filename=="qhdr":extract_qhdr()
            elif filename=="Used":extract_used()
            #elif (filename=="snd " or filename[:2]=="Ma" or filename[:2]=="Me" or (filename[0]=="M" and filename[3]=="h")) and filename!="Mtch": extract_audio()
            elif (filename=="snd " or (filename[0]=="M")) and filename!="Mtch": extract_audio()

            else: extract_unknown()
        
        if filename=="STR " or filename=="STRL" or filename=="Wrds" or filename=="STR#" or filename=="ANS#" or filename=="qhdr" or filename=="Used" or filename=="Dcoy" or filename=="Mtch" or filename=="Root":
            savejson(f"SRF/{srffilename}/strings.json")
        else: jsonf={}


if mode=="pack":
    print("Step 0: Packing data to array")
    if getpath(f"SRF/{srffilename}/strings.json").exists():
        pack_str()
        pack_strl_definitions() # changed to support WAY more formats than just STRL and Wrds
        pack_strhash()
        pack_anshash()
        pack_qhdr()
        pack_used()
    pack_audio()
    pack_unknown()
    

    print("Step 1: Dumping data")
    # sadly ai generated for loop here im not this advanced
    srfdatadump = bytearray()
    for entry in srfdata:
        srfdatadump.extend(entry["data"])
    # end of ai generated for loop here

    srfdatalenght=len(srfdatadump)

    print("Step 2: Calculating header size")
    # sadly ai generated for loop here im not this advanced: THE SEQUEL!!!!!
    # except i've messed with it myself!!!!!!! you will NOT believe what i changed!
    seen = set()
    orderoffilenames=[]

    for entry in srfdata:
        if entry["filename"] not in seen:
            seen.add(entry["filename"])
            orderoffilenames.append(entry["filename"])
    # end of ai generated for loop here sequel
    srfheadersize = (len(seen) * 8) + (len(srfdata) * 12) + 12

    print("Step 3: Making header")
    srfheader=bytearray()
    srfheader+=enc("macroman","srf1")
    srfheader+=enc("big32",srfdatalenght+srfheadersize)
    srfheader+=enc("big32",srfheadersize-12)
    srfdatadump=bytearray()
    c=0
    for entry1 in orderoffilenames:
        filename=entry1
        srfheader+=enc("macroman",filename)
        srfdatafixed=[]
        for i in srfdata:
            if i["filename"]==filename: srfdatafixed.append(i)
        srfheader+=enc("big32",len(srfdatafixed))
        for i in srfdatafixed:
            srfheader+=enc("big32",i["id"])
            srfheader+=enc("big32",srfheadersize+c)
            srfheader+=enc("big32",len(i["data"]))
            c+=len(i["data"])
            srfdatadump+=i["data"]
            


    
    #very much unfinished but uhh yeah
    print("Step 4: Combining header and data into srf file")
    srf = bytearray(srfheader + srfdatadump)
    savesrf("output.srf")
    
        
            
if len(sys.argv)<2: input("finished")
