#include <assert.h>
#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/reg.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <syscall.h>
#include <unistd.h>

/*
 * Fork a child process and set it up for tracing.
 * Replaces the child's image with the target program.
 */
pid_t run_target(char* const argv[])
{
    pid_t pid = fork();
    if (pid > 0) {
        return pid;
    } else if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            perror("ptrace");
            exit(1);
        }

        execv(argv[0], argv);
        
        perror("execv failed"); 
        exit(1);
    } else {
        perror("fork");
        exit(1);
    }
    return 0;
}

void* get_elf_content(const char* sym_name, const char* file_name)
{
    int elf_fd = open(file_name, O_RDONLY);
    if (elf_fd < 0) {
        perror("failed to open file");
        return NULL;
    }

    struct stat elf_stats;
    int ret = fstat(elf_fd, &elf_stats);
    if (ret < 0) {
        perror("fstat failed");
        close(elf_fd);
        return NULL;
    }
    long file_size = elf_stats.st_size;

    void* file_content = malloc(file_size);
    if (!file_content) {
        perror("malloc failed");
        close(elf_fd);
        return NULL;
    }

    ret = read(elf_fd, file_content, file_size);
    if (ret < file_size) {
        perror("read failed or incomplete");
        free(file_content);
        close(elf_fd);
        return NULL;
    }
    close(elf_fd);

    return file_content;
}

unsigned long parse_elf(const char* target_sym, void* file_contents)
{
    Elf64_Ehdr* ehdr = (Elf64_Ehdr*) file_contents;
    Elf64_Shdr* shdrs = (Elf64_Shdr *)((char*)file_contents + ehdr->e_shoff);

    Elf64_Shdr *symtab_shdr = NULL;
    Elf64_Shdr *strtab_shdr = NULL;

    for (int i = 0; i < ehdr->e_shnum; i++) {
        if (shdrs[i].sh_type == SHT_SYMTAB) {
            symtab_shdr = &shdrs[i];
            strtab_shdr = &shdrs[symtab_shdr->sh_link];
            break;
        }
    }

    if (!symtab_shdr || !strtab_shdr) {
        return 0;
    }

    Elf64_Sym *syms = (Elf64_Sym*)((char*)file_contents + symtab_shdr->sh_offset);
    char *strtab = (char*)file_contents + strtab_shdr->sh_offset;

    int num_syms = symtab_shdr->sh_size / sizeof(Elf64_Sym);

    for (int i = 0; i < num_syms; i++) {
        char* current_sym_name = strtab + syms[i].st_name;
        if (strcmp(current_sym_name, target_sym) == 0) {
            return syms[i].st_value;
        }
    }

    return 0;
}

static void print_params(struct user_regs_struct* regs, int nr_params)
{
    unsigned long long params[6] = {
        regs->rdi,
        regs->rsi,
        regs->rdx,
        regs->rcx,
        regs->r8,
        regs->r9
    };

    for (int i = 0; i < nr_params; i++) {
        printf("%d", (int)params[i]);
        if (i < nr_params - 1) {
            printf(", ");
        }
    }
}

static void step_over_breakpoint(pid_t child_pid,
                                 unsigned long bp_addr,
                                 long original_word,
                                 long trap_word,
                                 struct user_regs_struct* regs)
{
    int wait_status;

    ptrace(PTRACE_POKETEXT, child_pid, (void*)bp_addr, (void*)original_word);
    regs->rip -= 1;
    ptrace(PTRACE_SETREGS, child_pid, NULL, regs);
    ptrace(PTRACE_SINGLESTEP, child_pid, NULL, NULL);
    waitpid(child_pid, &wait_status, 0);
    ptrace(PTRACE_POKETEXT, child_pid, (void*)bp_addr, (void*)trap_word);
}

/*
 * Main debugger tracing loop.
 */
void run_tracer(pid_t child_pid, unsigned long addr, int nr_params)
{
    int wait_status;
    struct user_regs_struct regs;

    int depth = 0;
    int run_counter = 1;

    unsigned long ret_addr = 0;
    long ret_original_word = 0;
    int ret_bp_set = 0;
    unsigned long target_rsp = 0; 

    waitpid(child_pid, &wait_status, 0);

    if (WIFEXITED(wait_status)) {
        return;
    }

    long original_data = ptrace(PTRACE_PEEKTEXT, child_pid, (void*)addr, NULL);
    unsigned char first_byte = (unsigned char)(original_data & 0xFF);
    if (first_byte == 0x55) {
        printf("PRF:: This function starts by pushing rbp\n");
    }

    long trap_data = (original_data & 0xFFFFFFFFFFFFFF00UL) | 0xCC;
    ptrace(PTRACE_POKETEXT, child_pid, (void*)addr, (void*)trap_data);
    ptrace(PTRACE_CONT, child_pid, NULL, NULL);

    while (1) {
        waitpid(child_pid, &wait_status, 0);

        if (WIFEXITED(wait_status) || WIFSIGNALED(wait_status)) {
            break;
        }

        if (!WIFSTOPPED(wait_status) || WSTOPSIG(wait_status) != SIGTRAP) {
            ptrace(PTRACE_CONT, child_pid, NULL, NULL);
            continue;
        }

        ptrace(PTRACE_GETREGS, child_pid, NULL, &regs);
        if (regs.rip - 1 == addr) {
            if (depth == 0) {
                printf("PRF:: run #%d called with (", run_counter);
                print_params(&regs, nr_params);
                printf("):\n");
                target_rsp = regs.rsp + 8; 

                ret_addr = ptrace(PTRACE_PEEKTEXT, child_pid, (void*)regs.rsp, NULL);
                ret_original_word = ptrace(PTRACE_PEEKTEXT, child_pid, (void*)ret_addr, NULL);
                long ret_trap_word = (ret_original_word & 0xFFFFFFFFFFFFFF00UL) | 0xCC;
                ptrace(PTRACE_POKETEXT, child_pid, (void*)ret_addr, (void*)ret_trap_word);
                ret_bp_set = 1;
            } else {
                printf("PRF::     entered recursive call with (");
                print_params(&regs, nr_params);
                printf(")\n");
            }
            depth++;

            step_over_breakpoint(child_pid, addr, original_data, trap_data, &regs);
            ptrace(PTRACE_CONT, child_pid, NULL, NULL);
            continue;
        }
        else if (ret_bp_set && (regs.rip - 1 == ret_addr)) {
           
            if (regs.rsp == target_rsp) {
                int return_value = (int)regs.rax;

                ptrace(PTRACE_POKETEXT, child_pid, (void*)ret_addr, (void*)ret_original_word);
                regs.rip -= 1;
                ptrace(PTRACE_SETREGS, child_pid, NULL, &regs);
                
                printf("PRF::   call to function returned with %d\n", return_value);
                
                depth = 0; 
                run_counter++;
                ret_bp_set = 0; 
                
                ptrace(PTRACE_CONT, child_pid, NULL, NULL);
                continue;
            } else {
                long ret_trap_word = (ret_original_word & 0xFFFFFFFFFFFFFF00UL) | 0xCC;
                step_over_breakpoint(child_pid, ret_addr, ret_original_word, ret_trap_word, &regs);
                ptrace(PTRACE_CONT, child_pid, NULL, NULL);
                continue;
            }
        }

        ptrace(PTRACE_CONT, child_pid, NULL, NULL);
    }
}

int main(int argc, char* const argv[])
{
    if (argc < 4) {
        printf("usage: <sym_name> <number of input params> <elf_path> "
               "[optional input params for elf file]\n");
        return 0;
    }

    const char* sym_name  = argv[1];
    int nr_params         = strtol(argv[2], NULL, 10);
    const char* file_name = argv[3];

    void* file_content = get_elf_content(sym_name, file_name);

    if (file_content == NULL) {
        printf("PRF:: symbol not found\n");
        return 1;
    }
    unsigned long addr = parse_elf(sym_name, file_content);
    free(file_content);
    if (addr == 0) {
        printf("PRF:: symbol not found\n");
        return 1;
    } else {
        printf("PRF:: symbol address is 0x%lX\n", addr);
    }
    fflush(stdout);

    pid_t child_pid = run_target(argv + 3);
    run_tracer(child_pid, addr, nr_params);

    return 0;
}