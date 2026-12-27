// Streaming extractor for a sorted Geofabrik Japan OSM PBF. C++17, zlib.
#include <algorithm>
#include <cstdint>
#include <unistd.h>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <map>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <zlib.h>
using namespace std;
namespace fs=std::filesystem;
using V=string_view; using U=uint64_t; using I=uint32_t; using L=int64_t;
void check(bool x,const char*m){if(!x){fprintf(stderr,"failed %s\n",m);exit(2);}}
auto start=chrono::steady_clock::now();
void mark(const char*m){printf("%.3fs %s\n",chrono::duration<double>(chrono::steady_clock::now()-start).count(),m);fflush(stdout);}
struct Wire {
 const unsigned char *p,*e;
 Wire(V s={}):p((const unsigned char*)s.data()),e(p+s.size()){}
 bool more(){return p!=e;}
 U val(){U v=0;int i=0;while(true){check(p<e&&i<=63,"varint");auto c=*p++;v|=U(c&127)<<i;if(c<128)return v;i+=7;}}
 L sint(){U v=val();return (v>>1)^-(v&1);}
 U num=0; V bytes;
 int next(){if(!more())return 0;U k=val();check(k>=8,"field");int t=k&7;
 if(t==0)num=val();else{check(t==2||t==1||t==5,"type");U n=t==2?val():t==1?8:4;check(n<=U(e-p),"length");bytes=V((const char*)p,n);p+=n;}
 return int(k>>3);}
};
vector<V> st;
V str(U n){check(n<st.size(),"tag index");return st[n];}
bool granted(V v){return v=="yes"||v=="designated"||v=="permissive"||v=="official";}
struct Tags {
 bool deny=false,ban=false,side=false,foot=false,alley=true,forward=true,backward=true,explicitDir=false;
 V hw,oneway,dir="no";
 void add(V k,V v,bool node=false){
 if((k.size()>=12&&k.substr(k.size()-12)==":conditional")||k=="opening_hours"||((k=="foot"||k=="access")&&!granted(v)))deny=true;
 if(node){if((k=="barrier"&&v!="bollard")||(k=="locked"&&v=="yes")||(k=="highway"&&v=="construction"))deny=true;return;}
 if(k=="highway")hw=v;
 else if(k=="foot")foot=granted(v);
 else if(k=="service")alley=v=="alley";
 else if(k=="sidewalk")side=v=="both"||v=="left"||v=="right"||v=="yes";
 else if(k=="oneway")oneway=v;
 else if(k=="oneway:foot"){dir=v;explicitDir=true;}
 else if(k=="foot:forward")forward=granted(v);
 else if(k=="foot:backward")backward=granted(v);
 else if((k=="area"&&v=="yes")||k=="construction"||k=="disused"||k=="abandoned"||(k=="route"&&v=="ferry")||(k=="indoor"&&v=="yes")||(k=="sac_scale"&&v!="hiking"))deny=true;
 else if((k=="type"&&v=="restriction:foot")||k=="restriction:foot"||k.substr(0,17)=="restriction:foot:")ban=true;
 }
 I flags(){
 if(deny||hw.empty()||hw=="motorway"||hw=="motorway_link"||hw=="trunk"||hw=="trunk_link"||hw=="construction"||hw=="proposed"||hw=="busway"||hw=="raceway"||hw=="corridor")return 0;
 bool path=hw=="footway"||hw=="pedestrian"||hw=="steps"||hw=="path";
 if(path&&!explicitDir&&(oneway=="yes"||oneway=="-1"||oneway=="1"||oneway=="true"))return 0;
 if(!(path||foot||side||hw=="living_street"||hw=="residential"||hw=="unclassified"||hw=="tertiary"||(hw=="service"&&alley)))return 0;
 if(dir!="yes"&&dir!="no"&&dir!="-1")return 0;
 I f=(dir!="-1"&&forward)+2*(dir!="yes"&&backward);return f?(f+4*(hw=="steps")):0;}
};
template<class T>struct Files{
 map<int,FILE*> f; string prefix;
 Files(string s):prefix(s){}
 string name(int i){return prefix+to_string(i)+".bin";}
 void add(int i,T t){FILE*&h=f[i];if(!h){h=fopen(name(i).c_str(),"wbx");check(h,"create scratch");setvbuf(h,nullptr,_IOFBF,262144);}
 check(fwrite(&t,sizeof t,1,h)==1,"write scratch");}
 void close(){for(auto&[i,h]:f)if(h){check(!fclose(h),"close scratch");h=nullptr;}}
 vector<T> get(int i){string n=name(i);if(!fs::exists(n))return {};
 U size=fs::file_size(n);check(size%sizeof(T)==0&&size<700000000,"scratch size");vector<T> v(size/sizeof(T));FILE*h=fopen(n.c_str(),"rb");check(h&&fread(v.data(),sizeof(T),v.size(),h)==v.size()&&!fclose(h),"read scratch");fs::remove(n);return v;}
};
const int SH=27,SHIFT=21,BAND=20;
const U MASK=(1ULL<<56)-1;
struct Ref{U id;I pos,way;};
struct Pt{U id;int y,x;};
struct Item{Pt point;I pos;};
struct Edge{Pt a,b;};
Files<Ref> refs("ref");Files<Item> seq("seq");Files<Edge> bands("band");
U ways=0,roads=0,nn=0,nref=0,matched=0,blocked=0,wprev=0,edges=0;
unordered_set<U> restricted;
vector<Ref> rr;int part=-1;size_t cursor=0;U prevID=0;
void node(U id,L y,L x,bool deny){
 check(id>prevID,"unsorted nodes");prevID=id;nn++;
 int b=id>>SH;
 if(b!=part){part=b;cursor=0;rr.clear();rr.shrink_to_fit();rr=refs.get(b);sort(rr.begin(),rr.end(),[](auto&a,auto&b){return (a.id&MASK)<(b.id&MASK);});}
 while(cursor<rr.size()&&(rr[cursor].id&MASK)<id)cursor++;
 if(cursor==rr.size()||(rr[cursor].id&MASK)!=id)return;
 check(y>0&&x>0&&y<90000000000LL&&x<180000000000LL,"Japan latlon");
 int lat=nearbyint((double(y)/1e9)*1e6),lon=nearbyint((double(x)/1e9)*1e6);
 while(cursor<rr.size()&&(rr[cursor].id&MASK)==id){
 auto r=rr[cursor++];matched++;if(deny||restricted.count(r.way)){blocked++;continue;}
 seq.add(r.pos>>SHIFT,{{r.id,lat,lon},r.pos});}
}
void entity(int kind,V data,L gran,L lat,L lon){
 Wire w(data),keys,values,ids,ys,xs,kv,types;U ident=0;L y=0,x=0;
 while(int k=w.next()){
 if(kind==2){switch(k){case 1:ids=w.bytes;break;case 8:ys=w.bytes;break;case 9:xs=w.bytes;break;case 10:kv=w.bytes;break;}}
 else switch(k){case 1:ident=w.num;break;case 2:keys=w.bytes;break;case 3:values=w.bytes;break;
 case 8:if(kind==1)y=(w.num>>1)^-(w.num&1);else ids=w.bytes;break;
 case 9:if(kind==1)x=(w.num>>1)^-(w.num&1);else ids=w.bytes;break;case 10:types=w.bytes;break;}
 }
 if(kind==2){L id=0;bool tags=kv.more();while(ids.more()){id+=ids.sint();y+=ys.sint();x+=xs.sint();Tags t;
 if(tags)while(U k=kv.val())t.add(str(k),str(kv.val()),true);
 node(id,lat+y*gran,lon+x*gran,t.deny);}check(!ys.more()&&!xs.more()&&!kv.more(),"dense arrays");return;}
 Tags t;while(keys.more())t.add(str(keys.val()),str(values.val()),kind==1);check(!values.more(),"keys");
 if(kind==1)node((ident>>1)^-(ident&1),lat+y*gran,lon+x*gran,t.deny);
 if(kind==4&&t.ban){L m=0;while(ids.more()){m+=ids.sint();if(types.val()==1)restricted.insert(m);}}
 if(kind!=3)return;
 ways++;I flags=t.flags();if(!flags)return;roads++;L id=0;bool first=true;
 while(ids.more()){id+=ids.sint();check(id>0&&U(id)<MASK&&ident<=UINT32_MAX&&nref<UINT32_MAX,"reference");
 refs.add(id>>SH,{U(id)|(U(flags+8*first)<<56),I(nref++),I(ident)});first=false;}
}
string stamp;vector<U> offsets;
void scan(const char*path,bool second){
 FILE*h=fopen(path,"rb");check(h,"input");string head,blob,raw;size_t idx=0;
 while(true){if(second){if(idx>=offsets.size())break;check(!fseeko(h,offsets[idx++],SEEK_SET),"seek");}
 U pos=ftello(h);unsigned char sz[4];size_t r=fread(sz,1,4,h);if(!r&&feof(h))break;check(r==4,"frame");
 U n=0;for(auto c:sz)n=n*256+c;check(n>0&&n<65536,"header");head.resize(n);check(fread(head.data(),1,n,h)==n,"header read");
 Wire a(head);V type;U size=0;while(int k=a.next()){if(k==1)type=a.bytes;if(k==3)size=a.num;}check(size>0&&size<=33554432,"blob");blob.resize(size);check(fread(blob.data(),1,size,h)==size,"blob read");
 Wire b(blob);V data,z;uLong len=0;
 while(int k=b.next()){if(k==1)data=b.bytes;if(k==2)len=b.num;if(k==3)z=b.bytes;}
 if(z.size()){check(len>0&&len<=33554432,"raw size");raw.resize(len);uLong actual=len;check(uncompress((Bytef*)raw.data(),&actual,(const Bytef*)z.data(),z.size())==Z_OK&&actual==len,"zlib");data=raw;}check(data.size(),"codec");
 Wire blk(data);
 if(type=="OSMHeader"){while(int k=blk.next())if(k==32){time_t ts=blk.num;char date[40];strftime(date,40,"%Y-%m-%dT%H:%M:%SZ",gmtime(&ts));printf("OSM %s\n",date);stamp=string(date,10);}continue;}
 check(type=="OSMData","content");
 vector<V> groups;V strings;L gran=100,lat=0,lon=0;
 while(int k=blk.next()){if(k==1)strings=blk.bytes;if(k==2)groups.push_back(blk.bytes);if(k==17)gran=blk.num;if(k==19)lat=blk.num;if(k==20)lon=blk.num;}
 bool nodes=false,ready=false;
 for(V group:groups){Wire g(group);while(int kind=g.next()){bool isNode=kind==1||kind==2;nodes|=isNode;if(second!=isNode)continue;
 if(!ready){Wire s(strings);st.clear();while(int k=s.next())if(k==1)st.push_back(s.bytes);ready=true;}
 entity(kind,g.bytes,gran,lat,lon);}}
 if(nodes&&!second)offsets.push_back(pos);
 if(!second&&pos/400000000!=(pos+4+n+size)/400000000)mark(("scanned "+to_string(pos+4+n+size)).c_str());
 if(second&&idx%1000==0)mark(("node blocks "+to_string(idx)+" / "+to_string(offsets.size())).c_str());
 }
 check(!ferror(h),"input io");fclose(h);
}
void assemble(){
 Pt last={};
 for(I i=0;U(i)<<SHIFT<nref;i++){
 auto list=seq.get(i);vector<Pt> v(1<<SHIFT);for(auto&p:list)v[p.pos%v.size()]=p.point;
 for(auto p:v){
 if(last.id&&p.id&&!(p.id>>59)&&(p.x!=last.x||p.y!=last.y)){
 edges++;int row=p.y/10000;
 bands.add(row/BAND,{last,p});}
 last=p;}}
 bands.close();
}

struct Record{I row,col,n,e,plain,gzip;};

void variable(string& out,U x){while(x>=128){out+=char((x&127)|128);x>>=7;}out+=char(x);}
U zig(L x){return (U(x)<<1)^U(x>>63);}
struct KV {
 vector<Pt> pts;
 vector<U> arcs;
 string doc,gz;
 void encode(const vector<Edge>& data,const vector<I>& ids,int row,int col,Record&rec){
 pts.clear();arcs.clear();doc.clear();
 for(I j:ids){auto e=data[j];pts.push_back({e.a.id&MASK,e.a.y,e.a.x});pts.push_back({e.b.id&MASK,e.b.y,e.b.x});}
 auto less=[](const Pt&a,const Pt&b){return a.id<b.id;};
 sort(pts.begin(),pts.end(),less);pts.erase(unique(pts.begin(),pts.end(),[](auto&a,auto&b){return a.id==b.id;}),pts.end());
 check(pts.size()<(1U<<28),"tile index");
 auto rank=[&](Pt p)->U{p.id&=MASK;return lower_bound(pts.begin(),pts.end(),p,less)-pts.begin();};
 for(I j:ids){auto e=data[j];U u=rank(e.a),v=rank(e.b);U f=(e.b.id>>56)&7;
 if(u>v){swap(u,v);f=((f&1)<<1)|((f&2)>>1)|(f&4);}
 if(f&1)arcs.push_back((u<<32)|(v<<2)|1|((f>>1)&2));
 if(f&2)arcs.push_back((u<<32)|(v<<2)|((f>>1)&2));
 }
 // Keep private per-direction stair flags in a 4-bit field: bit 0 forward, 1 reverse, 2/3 stair flags.
 for(U &a:arcs){U dir=a&1,stair=(a>>1)&1;
 a=(a&0xffffffff00000000ULL)|(U(I(a)>>2)<<4)|(dir?1:2)|(stair?(dir?4:8):0);}
 sort(arcs.begin(),arcs.end());size_t n=0;
 for(U a:arcs){if(n&&(arcs[n-1]>>4)==(a>>4))arcs[n-1]|=a;else arcs[n++]=a;}
 doc.resize(64,0);
 doc+="{\"version\":4,\"tile\":\""+to_string(row)+"-"+to_string(col)+"\",\"snapshot\":\""+stamp+"\",\"source\":\"© OpenStreetMap contributors (ODbL 1.0)\",\"nodes\":"+to_string(pts.size())+",\"pairs\":"+to_string(n)+"}\n";
 // Four varint streams. Preserve microdegrees and signed directional differences exactly.
 U prev=0;for(auto&p:pts){variable(doc,p.id-prev);prev=p.id;}
 L y=0;for(auto&p:pts){variable(doc,zig(p.y-y));y=p.y;}
 L x=0;for(auto&p:pts){variable(doc,zig(p.x-x));x=p.x;}
 size_t i=0;I count=0;
 for(I u=0;u<pts.size();u++){size_t k=i;while(i<n&&(arcs[i]>>32)==u)i++;
 variable(doc,i-k);
 for(;k<i;k++){I f=I(arcs[k])&15;count+=!!(f&1)+!!(f&2);
 U v=I(arcs[k])>>4;check(v>u&&v<pts.size(),"target");variable(doc,((v-u-1)<<4)|f);}}
 check(i==n,"links");
 z_stream s{};check(deflateInit2(&s,6,Z_DEFLATED,31,8,Z_DEFAULT_STRATEGY)==Z_OK,"gzip init");gz.resize(deflateBound(&s,doc.size()));
 s.next_in=(Bytef*)doc.data();s.avail_in=doc.size();s.next_out=(Bytef*)gz.data();s.avail_out=gz.size();check(deflate(&s,Z_FINISH)==Z_STREAM_END,"gzip");gz.resize(s.total_out);deflateEnd(&s);
 rec={I(row),I(col),I(pts.size()),count,I(doc.size()),I(gz.size())};
 auto dest="compact/"+to_string(row)+"-"+to_string(col)+".test.gz";
 FILE*o=fopen(dest.c_str(),"wbx");check(o&&fwrite(gz.data(),1,gz.size(),o)==gz.size()&&!fclose(o),"pack");
 }
};
int main(int argc,char**argv){
 check(argc==3&&!chdir(argv[2]),"absolute pbf path and empty workdir required");
 scan(argv[1],false);refs.close();check(stamp.size()==10 && ways>30000000 && roads>7000000 && nref>50000000,"metadata");
 scan(argv[1],true);seq.close();vector<Ref>().swap(rr);
 check(matched >= nref*0.998,"missing nodes");
 assemble();check(edges>40000000,"missing edges");
 printf("snapshot=%s segments=%llu\n",stamp.c_str(),(unsigned long long)edges);
 FILE*f=fopen("date.txt","wx");check(f&&fprintf(f,"%s\n",stamp.c_str())>0&&!fclose(f),"stamp");
 check(fs::create_directory("compact"),"new folder");
 FILE*out=fopen("compact.csv","wx");check(out,"csv");fprintf(out,"row,col,nodes,edges,bytes,gzip\n");
 U total=0,bytes=0,files=0,segments=0;mark("compact begin");
 for(int b=0;b<9000/BAND;b++){
 auto data=bands.get(b);if(data.empty())continue;
 map<pair<int,int>,vector<I>> tiles;
 for(I j=0;j<data.size();j++){auto&p=data[j].b;
 if(p.y/10000/BAND==b){tiles[{p.y/100000*10,p.x/100000*10}].push_back(j);segments++;}}
 vector<pair<int,int>> keys;for(auto&[k,ids]:tiles)keys.push_back(k);
 atomic<size_t> next{0};thread pool[4];vector<Record> records(keys.size());
 for(auto&t:pool)t=thread([&](){KV state;while(1){auto i=next++;if(i>=keys.size())break;
 auto key=keys[i];state.encode(data,tiles.at(key),key.first,key.second,records[i]);}});
 for(auto&t:pool)t.join();
 for(auto p:records){fprintf(out,"%u,%u,%u,%u,%u,%u\n",p.row,p.col,p.n,p.e,p.plain,p.gzip);
 total+=p.gzip;bytes+=p.plain;files++;}
 if(b%10==0)mark(("compact "+to_string(b)+" "+to_string(total)).c_str());
 }
 check(!fclose(out),"output");printf("segments=%llu tiles=%llu raw=%llu gzip=%llu\n",(unsigned long long)segments,(unsigned long long)files,(unsigned long long)bytes,(unsigned long long)total);mark("compact end");
}
