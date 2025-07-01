# cgrep  
A command-line tool to extract and filter CDRs from Cirpack grnti log files.  
  
---  
  
### Dependencies  

For the "grep"-Part in `cgrep` to work, `ripgrep` (`rg`) is required. 
Please make sure it is installed on the system and in PATH.  
Install instructions: [https://github.com/BurntSushi/ripgrep/](https://github.com/BurntSushi/ripgrep/blob/master/README.md#installation)  

If no Package for your distribution is available, you can try to use the binary in the `ripgrep-AA.B.C-x86_64-unknown-linux-musl.tar.gz` version on the git [Releases Page](https://github.com/BurntSushi/ripgrep/releases)

 
### Build  
  
##### Using system default (probably glibc)  
```bash
cargo build --release
```
<br>  
  
If the system on which you compile has a newer version of `glibc` than the one you plan to run `cgrep` on you can try two things:  
1. Use `musl` instead of the defualt `glibc`.<br>  
2. Spin up a Docker container with an envoirement using an older `glibc` version.<br>  

To check your glibc-version: `ldd --version`
<br> 
  
##### Using musl  
1. Install the MUSL component with rustup: 
```bash
rustup component add rust-std-x86_64-unknown-linux-musl
```
2. Build using it: 
```bash
cargo build --release --target x86_64-unknown-linux-musl
``` 
<br>  
  
  
##### Using glibc 2.17  
1. Spin up a Docker container. Example Dockerfile:
```Dockerfile
# Start with a CentOS 7 base image  
FROM centos:7  
  
# Switch to CentOS Vault repositories  
RUN sed -i 's|mirrorlist=|#mirrorlist=|g' /etc/yum.repos.d/CentOS-* && \  
   sed -i 's|#baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|g' /etc/yum.repos.d/CentOS-*  
  
# Install necessary development tools and Rustup  
RUN yum update -y && \  
   yum groupinstall -y "Development Tools" && \  
   yum install -y wget curl gcc gcc-c++ git make && \  
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y  
  
# Set Rust environment variables  
ENV PATH="/root/.cargo/bin:$PATH"  
  
# Default command to start a shell  
CMD ["/bin/bash"]
```
2. Build Docker image
```bash
docker build -t rust-glibc-2.17 .
```
3. Run Docker image, Mount your Repo and connect to it interactivly
```bash
docker run -it --rm -v "$HOME/Path/to/Repo:/root/RustRepo" rust-glibc-2.17
```
4. Build using installed `glibc` version
```bash
cargo build --release
```
<br>

### Deploy  
To deploy the program, simply upload the binary to a directory listed in PATH.

> <u>Note</u>: For the colors to display as expected you need to be using a Terminal that has TrueColor-Support. <br>
> You can check if your terminal supports true color by checking the value of the environment variable $COLORTERM on your terminal. A value of truecolor or 24bit indicates that it should work.
