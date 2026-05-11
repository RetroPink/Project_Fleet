#!/usr/bin/env python3
"""
Custom Docker Compose security checker
Формат вывода совместим с Checkov для последующего парсинга Java-парсером
"""

import json
import sys
import re
from pathlib import Path
import yaml


class DockerComposeChecker:
    """Проверка безопасности Docker Compose файлов"""
    
    def __init__(self, file_path):
        self.file_path = Path(file_path)
        self.failed_checks = []
        self.compose_data = None
        self.lines = []
        
    def load_compose_file(self):
        """Загрузка и парсинг docker-compose файла"""
        try:
            with open(self.file_path, 'r', encoding='utf-8') as f:
                self.lines = f.readlines()
                f.seek(0)
                if self.file_path.suffix in ['.yml', '.yaml']:
                    self.compose_data = yaml.safe_load(f)
                else:
                    print(f"Warning: Unsupported file extension {self.file_path.suffix}", file=sys.stderr)
                    self.compose_data = yaml.safe_load(f)
            return True
        except Exception as e:
            print(f"Error loading {self.file_path}: {e}", file=sys.stderr)
            return False
    
    def find_line_number(self, search_key, section=None):
        """Поиск номера строки для указанного ключа"""
        pattern = re.compile(rf'^\s*{re.escape(search_key)}\s*[:=]')
        for i, line in enumerate(self.lines, 1):
            if pattern.search(line):
                if section is None or self._is_in_section(i, section):
                    return i, line.rstrip()
        return None, ""
    
    def _is_in_section(self, line_num, section):
        """Проверка, находится ли строка в указанной секции"""
        section_found = False
        for i, line in enumerate(self.lines, 1):
            if i > line_num:
                break
            if line.startswith(section + ':'):
                section_found = True
            elif line.startswith('  ') is False and line.strip().endswith(':'):
                section_found = False
        return section_found
    
    def add_failed_check(self, check_id, check_name, file_path, line_info):
        """Добавление проверки в список failed_checks"""
        code_block = []
        if line_info:
            line_num, line_content = line_info
            code_block.append([str(line_num), line_content])
        
        self.failed_checks.append({
            "check_id": check_id,
            "check_name": check_name,
            "file_path": str(file_path),
            "code_block": code_block
        })
    
    def check_privileged_containers(self):
        """CKV_DOCKER_1: Проверка на привилегированные контейнеры"""
        services = self.compose_data.get('services', {})
        for service_name, config in services.items():
            if config.get('privileged', False):
                line_info = self.find_line_number('privileged', service_name)
                self.add_failed_check(
                    "CKV_DOCKER_1",
                    f"Container {service_name} is running in privileged mode",
                    self.file_path,
                    line_info
                )
    
    def check_cpu_limits(self):
        """CKV_DOCKER_2: Проверка на отсутствие ограничений CPU"""
        services = self.compose_data.get('services', {})
        for service_name, config in services.items():
            deploy = config.get('deploy', {})
            resources = deploy.get('resources', {})
            limits = resources.get('limits', {})
            
            if 'cpus' not in limits and 'cpu_shares' not in config:
                line_info = self.find_line_number(service_name)
                self.add_failed_check(
                    "CKV_DOCKER_2", 
                    f"Container {service_name} has no CPU limits",
                    self.file_path,
                    line_info
                )
    
    def check_memory_limits(self):
        """CKV_DOCKER_3: Проверка на отсутствие ограничений памяти"""
        services = self.compose_data.get('services', {})
        for service_name, config in services.items():
            deploy = config.get('deploy', {})
            resources = deploy.get('resources', {})
            limits = resources.get('limits', {})
            
            if 'memory' not in limits and 'mem_limit' not in config:
                line_info = self.find_line_number(service_name)
                self.add_failed_check(
                    "CKV_DOCKER_3",
                    f"Container {service_name} has no memory limits",
                    self.file_path,
                    line_info
                )
    
    def check_read_only_filesystem(self):
        """CKV_DOCKER_4: Проверка на read-only файловую систему"""
        services = self.compose_data.get('services', {})
        for service_name, config in services.items():
            if not config.get('read_only', False):
                line_info = self.find_line_number('read_only', service_name) or \
                           self.find_line_number(service_name)
                self.add_failed_check(
                    "CKV_DOCKER_4",
                    f"Container {service_name} is not running with read-only root filesystem",
                    self.file_path,
                    line_info
                )
    
    def check_exposed_ports(self):
        """CKV_DOCKER_5: Проверка на exposed порты (потенциально небезопасно)"""
        services = self.compose_data.get('services', {})
        for service_name, config in services.items():
            ports = config.get('ports', [])
            for port_mapping in ports:
                if isinstance(port_mapping, str):
                    parts = port_mapping.split(':')
                    if len(parts) >= 2 and parts[0] != '127.0.0.1' and parts[0] != 'localhost':
                        line_info = self.find_line_number(port_mapping, service_name)
                        self.add_failed_check(
                            "CKV_DOCKER_5",
                            f"Container {service_name} exposes port {port_mapping} without binding to localhost",
                            self.file_path,
                            line_info
                        )
    
    def check_healthcheck(self):
        """CKV_DOCKER_6: Проверка наличия healthcheck"""
        services = self.compose_data.get('services', {})
        for service_name, config in services.items():
            if 'healthcheck' not in config:
                line_info = self.find_line_number(service_name)
                self.add_failed_check(
                    "CKV_DOCKER_6",
                    f"Container {service_name} has no healthcheck configured",
                    self.file_path,
                    line_info
                )
    
    def check_version_tag(self):
        """CKV_DOCKER_7: Проверка использования latest тега или отсутствия версии"""
        services = self.compose_data.get('services', {})
        for service_name, config in services.items():
            image = config.get('image', '')
            if ':' not in image or ':latest' in image:
                line_info = self.find_line_number('image', service_name)
                self.add_failed_check(
                    "CKV_DOCKER_7",
                    f"Container {service_name} uses latest tag or no version: {image}",
                    self.file_path,
                    line_info
                )
    
    def check_security_opt(self):
        """CKV_DOCKER_8: Проверка security_opt настроек"""
        services = self.compose_data.get('services', {})
        for service_name, config in services.items():
            security_opt = config.get('security_opt', [])
            has_no_new_privileges = any('no-new-privileges' in opt for opt in security_opt)
            
            if not has_no_new_privileges:
                line_info = self.find_line_number(service_name)
                self.add_failed_check(
                    "CKV_DOCKER_8",
                    f"Container {service_name} doesn't have no-new-privileges security option",
                    self.file_path,
                    line_info
                )
    
    def check_host_network(self):
        """CKV_DOCKER_9: Проверка использования host сети"""
        services = self.compose_data.get('services', {})
        for service_name, config in services.items():
            network_mode = config.get('network_mode', '')
            if network_mode == 'host':
                line_info = self.find_line_number('network_mode', service_name)
                self.add_failed_check(
                    "CKV_DOCKER_9",
                    f"Container {service_name} is using host network mode",
                    self.file_path,
                    line_info
                )
    
    def run_all_checks(self):
        """Запуск всех проверок"""
        checks = [
            self.check_privileged_containers,
            self.check_cpu_limits,
            self.check_memory_limits,
            self.check_read_only_filesystem,
            self.check_exposed_ports,
            self.check_healthcheck,
            self.check_version_tag,
            self.check_security_opt,
            self.check_host_network
        ]
        
        for check in checks:
            try:
                check()
            except Exception as e:
                print(f"Error in check {check.__name__}: {e}", file=sys.stderr)
    
    def generate_output(self):
        """Генерация вывода в формате Checkov"""
        output = {
            "results": {
                "failed_checks": self.failed_checks
            }
        }
        return json.dumps(output, indent=2)


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 docker_compose_checker.py <docker-compose-file>")
        sys.exit(1)
    
    file_path = sys.argv[1]
    
    checker = DockerComposeChecker(file_path)
    
    if not checker.load_compose_file():
        sys.exit(1)
    
    checker.run_all_checks()
    print(checker.generate_output())


if __name__ == "__main__":
    main()